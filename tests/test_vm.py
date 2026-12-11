import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from mcp_radar import vm_broker
from mcp_radar.runtime import observe_runtime, reconcile_run
from mcp_radar.vm_guest import _copy_device, _inventory, _runtime


@unittest.skipUnless(os.name == "posix", "Linux VM protocol is tested on POSIX")
class VMTests(unittest.TestCase):
    def test_operator_profile_requires_matching_disks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "disk.raw"
            image.write_bytes(b"trusted-image-fixture")
            profiles = root / "profiles.json"
            profile = {
                "mode": "stdio",
                "artifactSha256": "a" * 64,
                "arch": "x86_64",
                "image": "disk.raw",
                "imageSha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            }
            profiles.write_text(json.dumps({"fixture": profile}))
            profiles.chmod(0o600)
            image.chmod(0o600)
            parsed = vm_broker._read_profiles(profiles)["fixture"]
            with patch("shutil.which", return_value="/fixture/qemu"):
                cmd = vm_broker.qemu_command(
                    parsed, root / "payload", root / "ctrl", tcg=True
                )
            self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
            self.assertIn("snapshot=on", ",".join(cmd))
            self.assertIn("readonly=on", ",".join(cmd))
            self.assertNotIn("-virtfs", cmd)
            profiles.write_text(
                json.dumps({"native": {**profile, "guestOS": "windows"}})
            )
            with self.assertRaisesRegex(ValueError, "Linux guests"):
                vm_broker._read_profiles(profiles)
            profiles.write_text(json.dumps({"fixture": profile}))
            image.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                vm_broker._read_profiles(profiles)

    def test_guest_inventory_uses_only_protocol_lists(self):
        read, write = os.pipe()
        stdout = os.fdopen(read, "rb")
        methods = []

        class Input:
            def write(self, data):
                rpc = json.loads(data)
                methods.append(rpc["method"])
                if "id" in rpc:
                    value = {
                        "tools": [
                            {"name": "fixture", "inputSchema": {"type": "object"}}
                        ]
                    }
                    if rpc["method"] == "initialize":
                        value = {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {"tools": {}},
                        }
                    os.write(
                        write,
                        json.dumps(
                            {"jsonrpc": "2.0", "id": rpc["id"], "result": value}
                        ).encode()
                        + b"\n",
                    )

            def flush(self):
                pass

        try:
            out = _inventory(
                type("FixtureProcess", (), {"stdin": Input(), "stdout": stdout})()
            )
        finally:
            os.close(write)
            stdout.close()
        self.assertEqual(out["coverage"], "complete")
        self.assertEqual(out["objects"]["tools"][0]["name"], "fixture")
        self.assertEqual(
            methods, ["initialize", "notifications/initialized", "tools/list"]
        )

    def test_guest_fixture_copy_digest_and_device_padding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "block"
            data.write_bytes(b"fixture\0\0")
            _copy_device(
                data,
                {"size": 7, "sha256": hashlib.sha256(b"fixture").hexdigest()},
                root / "valid",
            )
            self.assertEqual((root / "valid").read_bytes(), b"fixture")
            with self.assertRaises(ValueError):
                _copy_device(data, {"size": 7, "sha256": "0" * 64}, root / "wrong")

    def test_granular_owned_workflow_event_exposes_only_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            class MockFixture:
                def wait(self, timeout):
                    (root / "sample.txt").write_text("sample observation")
                    return 0

            report = _runtime(
                {"workflow": "fixture-write", "runtimeFiles": ["sample.txt"]},
                MockFixture,
                root,
            )
            self.assertEqual(report["coverage"], "complete")
            self.assertEqual(report["events"][1]["kind"], "file_change")
            self.assertEqual(
                report["events"][1]["afterSha256"],
                hashlib.sha256(b"sample observation").hexdigest(),
            )
            self.assertNotIn("sample observation", json.dumps(report))
            with self.assertRaises(ValueError):
                _runtime(
                    {"workflow": "fixture-write", "runtimeFiles": ["../outside"]},
                    MockFixture,
                    root,
                )

    def test_broker_client_lifecycle_with_simulated_guest_channel(self):
        # Exercises the actual broker and client protocol; the hypervisor is
        # replaced with a synthetic guest device, no MCP artifact executes here.
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            artifact = root / "inert"
            artifact.write_bytes(b"inert")
            digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            sock = root / "runner.sock"
            observation = {"kills": 0, "joins": 0}

            class SyntheticQemu:
                def __init__(self, args, **kwargs):
                    self.stdin = type(
                        "OwnerPipe",
                        (),
                        {
                            "close": lambda _: observation.update(
                                kills=observation["kills"] + 1
                            )
                        },
                    )()
                    port = Path(
                        next(v for v in args if v.startswith("socket,id=ctrl,path="))
                        .split("path=")[1]
                        .split(",")[0]
                    )
                    self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.server.bind(str(port))
                    self.server.listen(1)

                    def guest():
                        conn, _ = self.server.accept()
                        with conn, conn.makefile("rwb", buffering=0) as stream:
                            vm_broker._write(stream, {"type": "guest_ready"})
                            request = vm_broker._line(stream)
                            observation["fixture"] = request["sha256"]
                            vm_broker._write(
                                stream,
                                {
                                    "type": "inventory_result",
                                    "coverage": "complete",
                                    "objects": {"tools": [{"name": "demo"}]},
                                    "protocolVersion": "2025-11-25",
                                },
                            )

                    self.thread = threading.Thread(target=guest, daemon=True)
                    self.thread.start()

                def poll(self):
                    return None

                def wait(self, timeout):
                    self.thread.join(timeout)
                    self.server.close()
                    observation["joins"] += 1
                    return 0

            with vm_broker.Broker(str(sock), vm_broker.Handler) as srv:
                os.chmod(sock, 0o600)
                srv.tcg = True
                srv.profiles = {
                    "demo": {
                        "arch": "x86_64",
                        "image": "/fixture.raw",
                        "artifactSha256": digest,
                    }
                }
                grant = {
                    "digest": digest,
                    "profile": "demo",
                    "revoked": False,
                    "mode": "stdio",
                    "expiresAt": (
                        datetime.now(timezone.utc) + timedelta(minutes=10)
                    ).isoformat(),
                }
                with (
                    patch("shutil.which", return_value="/fake-qemu"),
                    patch.object(vm_broker.subprocess, "Popen", SyntheticQemu),
                ):
                    thread = threading.Thread(target=srv.handle_request, daemon=True)
                    thread.start()
                    report = observe_runtime(
                        artifact,
                        digest,
                        "demo",
                        "grant",
                        lambda _: grant,
                        runner_socket=sock,
                        guest_os="linux",
                    )
                    thread.join(2)
                self.assertTrue(report["details"]["destroyed"])
                self.assertEqual(report["details"]["guestOS"], "linux")
                self.assertEqual(
                    report["details"]["objects"]["tools"][0]["name"], "demo"
                )
                self.assertEqual(
                    observation, {"kills": 1, "joins": 1, "fixture": digest}
                )
            # Simulate a stale socket after the sender missed a receipt. Reopening
            # the ledger must never turn an unrelated / unknown ID into success.
            with (
                vm_broker._socket_guard(sock),
                vm_broker.Broker(str(sock), vm_broker.Handler) as restarted,
            ):
                sock.chmod(0o600)
                for run, expected in [
                    (report["details"]["runId"], "destroyed"),
                    ("f" * 32, "cleanup_pending"),
                ]:
                    thread = threading.Thread(
                        target=restarted.handle_request, daemon=True
                    )
                    thread.start()
                    self.assertEqual(reconcile_run(run, sock)["status"], expected)
                    thread.join(2)
