import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from mcp_radar.config import audit_config


class ConfigurationAuditTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "config.json"

    def config(self, servers, key="mcpServers"):
        self.path.write_text(json.dumps({key: servers}))
        return audit_config(self.path)

    def test_redacted_claims_and_source_correlation(self):
        report = self.config(
            {
                "fs": {
                    "command": "npx",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@1.2.3",
                        "/Users/person1/Documents",
                        "~/Projects",
                        "--token",
                        "SECRET1",
                    ],
                    "env": {"KEY": "SECRET2"},
                },
                "remote": {
                    "url": "https://u:SECRET3@example.org/SECRET4?k=SECRET5",
                    "headers": {"Authorization": "SECRET6"},
                },
            }
        )
        data = json.dumps(report)
        for text in ["SECRET" + str(n) for n in range(1, 7)] + ["person1"]:
            self.assertNotIn(text, data)
        fs, remote = report["details"]["servers"]
        self.assertEqual(fs["sourceHint"]["version"], "1.2.3")
        self.assertEqual(
            [c["path"] for c in fs["scopeClaims"]], ["~/Documents", "~/Projects"]
        )
        self.assertEqual(remote["endpointHint"]["hostname"], "example.org")
        self.assertEqual(report["details"]["effectiveAuthorization"], "unknown")

    def test_latest_preserves_only_the_valid_package_spec(self):
        servers = {name: {"command": "npx", "args": [spec, "--token", "PRIVATE_VALUE"]}
                   for name, spec in {"valid": "@scope/pkg@latest", "bad": "pkg@1@latest"}.items()}
        report = self.config(servers)
        bad, valid = report["details"]["servers"]
        self.assertNotIn("sourceHint", bad)
        self.assertEqual(valid["sourceHint"], {"name": "@scope/pkg", "kind": "npm", "tag": "latest", "fixed": False, "version": None})
        self.assertNotIn("PRIVATE_VALUE", json.dumps(report))

    def test_platform_home_paths_and_unc_redaction(self):
        result = self.config(
            {
                "demo": {
                    "command": "npx",
                    "args": [
                        "@modelcontextprotocol/server-filesystem",
                        r"C:\Users\alice\Docs",
                        "/home/bob/Documents",
                        r"\\sensitive-host\private",
                        "/home/bob/not-safe?token=SECRET",
                    ],
                }
            }
        )
        self.assertEqual(
            [c["path"] for c in result["details"]["servers"][0]["scopeClaims"]],
            ["~/Docs", "~/Documents", "[redacted]", "[redacted]"],
        )
        for secret in ("bob", "alice", "sensitive-host", "SECRET"):
            self.assertNotIn(secret, json.dumps(result))

    def test_launcher_hints(self):
        for cmd, args, kind in (
            ("uvx", ["my_pkg==0.4", "--token=SECRET"], "pypi"),
            ("pipx", ["run", "--spec", "my.pkg==0.4", "app"], "pypi"),
            ("npx", ["@org/thing@1.0.0"], "npm"),
        ):
            with self.subTest(cmd=cmd):
                result = self.config(
                    {"demo": {"command": cmd, "args": args}}, "servers"
                )
                self.assertEqual(
                    result["details"]["servers"][0]["sourceHint"]["kind"], kind
                )
                self.assertNotIn("SECRET", json.dumps(result))
        for cmd, args in (
            ("npx", ["--mystery", "SECRET"]),
            ("pipx", ["install", "SECRET"]),
            ("node", ["/Users/person/SECRET.js"]),
            ("python", ["-c", "SECRET"]),
            ("docker", ["run", "--unknown", "SECRET"]),
        ):
            with self.subTest(cmd=cmd):
                self.assertNotIn(
                    "SECRET",
                    json.dumps(self.config({"x": {"command": cmd, "args": args}})),
                )

    def test_docker_projection(self):
        report = self.config(
            {
                "demo": {
                    "command": "docker",
                    "args": [
                        "run",
                        "-v",
                        "/Users/person1/.ssh:/data:ro",
                        "-p",
                        "127.0.0.1:8000:8000",
                        "--network",
                        "host",
                        "-e",
                        "K=SECRET",
                        "ghcr.io/example/server:latest",
                    ],
                }
            }
        )
        server = report["details"]["servers"][0]
        self.assertFalse(server["sourceHint"]["fixed"])
        self.assertEqual(
            [c["kind"] for c in server["scopeClaims"]], ["mount", "port", "network"]
        )
        self.assertEqual(server["scopeClaims"][0]["source"], "~/.ssh")
        self.assertEqual(server["scopeClaims"][0]["mode"], "ro")
        self.assertEqual(server["environmentNames"], ["K"])
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertNotIn("person1", json.dumps(report))

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_signed_policy_bound_to_digest_and_time(self):
        report = self.config({"demo": {"url": "https://notes.invalid/mcp"}})
        directory = self.path.parent

        def openssl(*args):
            subprocess.run(
                ["openssl", *args],
                cwd=directory,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )

        openssl("genrsa", "-out", "private", "2048")
        openssl("pkey", "-in", "private", "-pubout", "-out", "pub")
        receipt = {
            "version": 1,
            "projectionSha256": report["source"]["sha256"],
            "issuedAt": "2000-01-01T00:00:00Z",
            "expiresAt": "2100-01-01T00:00:00Z",
            "grants": [
                {
                    "principal": "demo-user",
                    "server": "demo",
                    "tool": "send",
                    "access": "send",
                    "scope": "*",
                }
            ],
        }

        def sign():
            (directory / "receipt").write_text(json.dumps(receipt))
            openssl(
                "dgst", "-sha256", "-sign", "private", "-out", "signature", "receipt"
            )

        def verify():
            return audit_config(
                self.path,
                receipt_path=directory / "receipt",
                signature_path=directory / "signature",
                trusted_key_path=directory / "pub",
            )

        sign()
        self.assertEqual(
            verify()["details"]["servers"][0]["verifiedGrants"][0]["tool"], "send"
        )
        for settings, other in [
            (
                {"url": "https://notes.invalid/teams/red/mcp"},
                {"url": "https://notes.invalid/teams/blue/mcp"},
            ),
            (
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"Authorization": "hidden-A"},
                },
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"Authorization": "hidden-B"},
                },
            ),
            (
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"X-Tenant": "hidden-A"},
                },
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"X-Tenant": "hidden-B"},
                },
            ),
            (
                {"command": "npx", "args": ["thing", "hidden-A"]},
                {"command": "npx", "args": ["thing", "hidden-B"]},
            ),
        ]:
            with self.subTest(settings=list(settings)):
                a = self.config({"demo": settings})
                receipt["projectionSha256"] = a["source"]["sha256"]
                sign()
                b = self.config({"demo": other})
                self.assertEqual(a["source"]["sha256"], b["source"]["sha256"])
                replay = verify()
                self.assertEqual(replay["details"]["unboundReceiptServers"], ["demo"])
                self.assertEqual(replay["details"]["effectiveAuthorization"], "unknown")
                self.assertEqual(
                    replay["coverage"]["effective_authorization"], "not_run"
                )
                self.assertFalse(replay["details"]["servers"][0].get("verifiedGrants"))
                self.assertFalse(replay["conditions"] or replay["findings"])
                for private in ("hidden-A", "hidden-B", "/teams/red", "/teams/blue"):
                    self.assertNotIn(private, json.dumps(replay))
        report = self.config({"demo": {"url": "https://notes.invalid/mcp"}})
        receipt["projectionSha256"] = report["source"]["sha256"]
        receipt["grants"] = [
            {
                "principal": "dev",
                "server": "demo",
                "tool": name,
                "access": access,
                "scope": "/data",
                "executionContext": "context1",
                "dataClass": category,
                "confirmationRequired": True,
            }
            for name, access, category in (
                ("read", "read", "private"),
                ("issue", "read", "untrusted_input"),
                ("post", "send", "external_destination"),
            )
        ]
        sign()
        combinations = verify()["details"]["conditionalCombinations"]
        self.assertEqual(len(combinations), 1)
        self.assertEqual(combinations[0]["confirmation"], "required")
        receipt["grants"][2]["executionContext"] = "other-context"
        sign()
        self.assertFalse(verify()["details"]["conditionalCombinations"])
        receipt["expiresAt"] = receipt["issuedAt"]
        sign()
        with self.assertRaisesRegex(ValueError, "validity window"):
            verify()
        (directory / "receipt").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "signature"):
            verify()
