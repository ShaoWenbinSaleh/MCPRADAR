"""macOS provider policy and owned witness contracts; full VM exercise is opt-in."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from mcp_radar import macos_broker, macos_guest


class MacProviderTests(unittest.TestCase):
    def test_blackholed_interface_and_no_host_sharing(self):
        argv = macos_broker.isolated_run_argv("tart", "mr-fixture", 9)
        self.assertEqual(argv[-2:], ["--net-fd", "9"])
        for flag in (
            "--no-usb-accessories",
            "--no-graphics",
            "--no-audio",
            "--no-clipboard",
        ):
            self.assertIn(flag, argv)
        self.assertFalse(
            any(f in argv for f in ("--dir", "--net-host", "--net-bridged", "--vnc"))
        )

    def test_mismatched_os_is_refused_before_artifact_transfer(self):
        import socket
        import threading

        from mcp_radar.vm_broker import Broker, Handler, _line, _write

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "runner.sock"
            with Broker(str(path), Handler) as server:
                server.guest_os = "macos"
                server.profiles = {
                    "owned": {"mode": "runtime", "artifactSha256": "2" * 64}
                }
                thread = threading.Thread(target=server.handle_request)
                thread.start()
                try:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                        sock.connect(str(path))
                        with sock.makefile("rwb") as io:
                            _write(
                                io,
                                {
                                    "schemaVersion": 1,
                                    "type": "prepare",
                                    "guestOS": "windows",
                                    "runId": "1" * 32,
                                    "size": 1,
                                    "mode": "runtime",
                                    "profile": "owned",
                                    "sha256": "2" * 64,
                                },
                            )
                            self.assertEqual(_line(io)["type"], "refused")
                finally:
                    thread.join(timeout=3)

    def test_seal_covers_firmware_configuration_and_disk(self):
        with tempfile.TemporaryDirectory() as path:
            home = Path(path)
            base = home / "vms" / "test"
            base.mkdir(parents=True)
            (base / "config.json").write_text('{"os":"darwin","arch":"arm64"}')
            (base / "disk.img").write_bytes(b"disk")
            (base / "nvram.bin").write_bytes(b"firmware")
            first = macos_broker.image_seal(home, "test")
            (base / "nvram.bin").write_bytes(b"changed")
            self.assertNotEqual(first, macos_broker.image_seal(home, "test"))
            digest_file = hashlib.file_digest

            def change_firmware_after_read(stream, algorithm):
                result = digest_file(stream, algorithm)
                if Path(stream.name).name == "nvram.bin":
                    (base / "nvram.bin").write_bytes(b"new boot configuration")
                return result

            with (
                patch.object(
                    hashlib, "file_digest", side_effect=change_firmware_after_read
                ),
                self.assertRaisesRegex(ValueError, "changed"),
            ):
                macos_broker.image_seal(home, "test")
            (base / "state.vzvmsave").write_bytes(b"stale")
            with self.assertRaises(ValueError):
                macos_broker.image_seal(home, "test")

    def test_witness_requires_exact_private_file_content(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            fixture = Path(__file__).parent / "fixtures" / "owned_macos_fixture.py"
            with patch.object(
                macos_guest, "require_guest", return_value="VirtualMac-contract"
            ):
                result = macos_guest.witness(
                    root, [sys.executable, "-I", str(fixture.resolve())]
                )
            self.assertEqual(result["coverage"], "complete")
            self.assertEqual(
                [e["kind"] for e in result["events"]],
                ["process_start", "file_read", "connection_accepted", "process_exit"],
            )
            self.assertEqual(
                result["events"][1]["sha256"],
                hashlib.sha256((root / "fixture-input.bin").read_bytes()).hexdigest(),
            )

    def test_connection_alone_does_not_prove_read(self):
        with tempfile.TemporaryDirectory() as folder:
            script = (
                "import os,socket; s=socket.create_connection(('127.0.0.1',"
                "int(os.environ['MCP_RADAR_FIXTURE_PORT'])));s.sendall(b'nothing');s.close()"
            )
            with patch.object(
                macos_guest, "require_guest", return_value="VirtualMac-contract"
            ):
                result = macos_guest.witness(
                    Path(folder), [sys.executable, "-I", "-c", script]
                )
            self.assertEqual(result["coverage"], "partial")
            self.assertEqual(
                [e["kind"] for e in result["events"]],
                ["process_start", "connection_accepted", "process_exit"],
            )

    def test_npm_staging_skips_hooks_and_rejects_external_dependencies(self):
        import io
        import tarfile

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            marker = root / "hook-ran"

            def pack(conf):
                with tarfile.open(root / "fixture", "w:gz") as archive:
                    for name, data in (
                        ("package.json", json.dumps(conf).encode()),
                        ("server.js", b"//fixture"),
                    ):
                        member = tarfile.TarInfo("package/" + name)
                        member.size = len(data)
                        archive.addfile(member, io.BytesIO(data))

            conf = {
                "name": "notes",
                "bin": {"notes": "server.js"},
                "scripts": {"preinstall": "touch " + str(marker)},
            }
            pack(conf)
            self.assertEqual(
                macos_guest.npm_entry(root),
                {"entry": "server.js", "skippedHooks": ["preinstall"]},
            )
            self.assertFalse(marker.exists())
            pack({**conf, "dependencies": {"external": "1"}})
            with self.assertRaises(ValueError):
                macos_guest.npm_entry(root)

    def test_physical_host_cannot_identify_as_guest(self):
        with (
            patch.object(subprocess, "check_output", return_value="MacBookPro18,1\n"),
            self.assertRaises(RuntimeError),
        ):
            macos_guest.require_guest()

    def test_guest_routes_counted_and_virtiofs_refused(self):
        with patch.object(
            subprocess,
            "check_output",
            side_effect=[
                "/dev/disk on / (apfs)",
                "Destination Gateway",
                "default fe80::1%utun0 UGc",
            ],
        ):
            result = macos_guest.isolation_checks()
            self.assertEqual(
                result,
                {"ipv4DefaultRoutes": 0, "ipv6DefaultRoutes": 1, "virtiofsMounts": 0},
            )
        with (
            patch.object(
                subprocess,
                "check_output",
                return_value="share on /Volumes/share (virtiofs, nosuid)",
            ),
            self.assertRaises(RuntimeError),
        ):
            macos_guest.isolation_checks()

    def test_guest_staging_reads_only_the_bound_frame(self):
        from unittest.mock import Mock

        payload = b"framed payload over virtio"
        digest = hashlib.sha256(payload).hexdigest()
        stream = Mock()
        stream.buffer.read.return_value = payload
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(macos_guest, "require_guest", return_value="VirtualMac"),
            patch.object(sys, "stdin", stream),
        ):
            root = Path(folder) / "guest"
            self.assertEqual(
                macos_guest.install(root, digest, len(payload), "fixture"),
                {"sha256": digest},
            )
            stream.buffer.read.assert_called_once_with(len(payload))
            self.assertEqual((root / "fixture").read_bytes(), payload)

    def test_transfer_survives_multiple_watchdog_polls(self):
        import threading
        import time

        payload = b"fixture" * 120000
        script = "import hashlib,sys,time;time.sleep(.4);print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())"
        received = macos_broker._process(
            [sys.executable, "-I", "-c", script],
            threading.Event(),
            time.monotonic() + 5,
            data=payload,
            environment={},
        )
        self.assertEqual(received.decode().strip(), hashlib.sha256(payload).hexdigest())


@unittest.skipUnless(
    os.environ.get("MCP_RADAR_MAC_TEST_SOCKET"),
    "requires a sealed macOS ARM64 guest and Tart",
)
class MacRealGuestTests(unittest.TestCase):
    def test_stdio_and_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "workspace"

            def cli(*args):
                p = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "mcp_radar",
                        "-w",
                        str(root),
                        *map(str, args),
                    ],
                    timeout=510,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertIn(p.returncode, (0, 3), p.stderr)
                return json.loads(p.stdout)

            cli("init", root)
            default_fixture = (
                Path(__file__).parent / "fixtures" / "owned_macos_fixture.py"
            )
            fixture = Path(os.environ.get("MCP_RADAR_MAC_TEST_NATIVE", default_fixture))
            cases = [
                ("stdio", "macos-stdio", "binary", fixture),
                ("runtime", "macos-runtime", "binary", fixture),
            ]
            if npm := os.environ.get("MCP_RADAR_MAC_TEST_NPM"):
                cases.append(("stdio", "macos-npm", "npm", Path(npm)))
            for mode, profile, kind, artifact in cases:
                src = cli("ingest", kind, artifact, "--subject", "owned-macos-fixture")[
                    "sourceId"
                ]
                expires = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
                grant = cli(
                    "grant",
                    src,
                    "--guest-os",
                    "macos",
                    "--profile",
                    profile,
                    "--mode",
                    mode,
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
                    os.environ["MCP_RADAR_MAC_TEST_SOCKET"],
                )
                self.assertEqual(report["coverage"]["runtime"], "complete", report)
                self.assertEqual(report["details"]["guestOS"], "macos")
                self.assertEqual(
                    report["details"]["isolationChecks"]["virtiofsMounts"], 0
                )
                if mode == "stdio":
                    self.assertEqual(
                        [x["name"] for x in report["details"]["objects"]["tools"]],
                        ["vm_echo"],
                    )
                else:
                    events = report["details"]["events"]
                    self.assertEqual(
                        [e["kind"] for e in events],
                        [
                            "process_start",
                            "file_read",
                            "connection_accepted",
                            "process_exit",
                        ],
                    )
                    self.assertTrue(events[-1]["guestModel"].startswith("VirtualMac"))
                    self.assertEqual(events[0]["pid"], events[-1]["pid"])
                    self.assertEqual(
                        {e["operationId"] for e in events}, {"owned-file-read"}
                    )
                    self.assertEqual(events[-1]["exitCode"], 0)
                receipt = cli(
                    "reconcile",
                    report["details"]["runId"],
                    "--runner-socket",
                    os.environ["MCP_RADAR_MAC_TEST_SOCKET"],
                )
                self.assertEqual(receipt["status"], "destroyed")
