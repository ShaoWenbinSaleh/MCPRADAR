"""Exercise full-config signatures through the CLI without persisting secret inputs."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import shutil
import subprocess
import unittest

import test_workflow


@unittest.skipUnless(
    shutil.which("openssl"), "requires an independent signature issuer"
)
class FullConfigReceipt(unittest.TestCase):
    setUp = test_workflow.Workflow.setUp
    cli = test_workflow.Workflow.cli

    def test_exact_config_and_no_cross_deployment_replay(self):
        def openssl(*args, message=None):
            subprocess.run(
                ["openssl", *args],
                input=message,
                cwd=self.root,
                capture_output=True,
                check=True,
            )

        openssl("genrsa", "-out", "admin.pem", "2048")
        openssl("pkey", "-in", "admin.pem", "-pubout", "-out", "public.pem")
        config_path = self.root / "client.json"
        receipt_path = self.root / "receipt.json"
        signature_path = self.root / "signature"
        verify_options = [
            "--receipt-path",
            receipt_path,
            "--signature-path",
            signature_path,
            "--trusted-key-path",
            self.root / "public.pem",
        ]

        def audit(settings, options=()):
            configuration = {"mcpServers": {"notes": settings}}
            config_path.write_text(json.dumps(configuration, ensure_ascii=False))
            source = self.cli("ingest", "config", config_path, *options)
            return self.cli("inspect", source["sourceId"])

        cases = (
            (
                {
                    "url": "https://notes.invalid/\u79d8\u5bc6/RED_PRIVATE",
                    "headers": {"Authorization": "TEST_TOKEN_ONE"},
                },
                {
                    "url": "https://notes.invalid/\u79d8\u5bc6/BLUE_PRIVATE",
                    "headers": {"Authorization": "TEST_TOKEN_ONE"},
                },
            ),
            (
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"Authorization": "TEST_TOKEN_ONE"},
                },
                {
                    "url": "https://notes.invalid/mcp",
                    "headers": {"Authorization": "TEST_TOKEN_TWO"},
                },
            ),
            (
                {"command": "npx", "args": ["notes@1.2.3", "--token", "LOCAL_FAKE_A"]},
                {"command": "npx", "args": ["notes@1.2.3", "--token", "LOCAL_FAKE_B"]},
            ),
        )
        forbidden = [
            s.encode()
            for s in (
                "RED_PRIVATE",
                "BLUE_PRIVATE",
                "TEST_TOKEN_ONE",
                "TEST_TOKEN_TWO",
                "LOCAL_FAKE_A",
                "LOCAL_FAKE_B",
            )
        ]
        results = []
        for label, (original, replacement) in zip(
            ("private_route", "authenticated_endpoint", "fixed_npm"), cases, strict=True
        ):
            with self.subTest(settings=list(original)):
                primary = audit(original)
                other = audit(replacement)
                projection = primary["source"]["sha256"]
                self.assertEqual(other["source"]["sha256"], projection)
                now = datetime.now(timezone.utc)
                doc = {
                    "version": 2,
                    "projectionSha256": projection,
                    "issuedAt": (now - timedelta(minutes=1)).isoformat(),
                    "expiresAt": (now + timedelta(hours=1)).isoformat(),
                    "grants": [
                        {
                            "principal": "qa",
                            "tool": "read_note",
                            "server": "notes",
                            "access": "read",
                            "scope": "/data",
                        }
                    ],
                }
                receipt_path.write_text(json.dumps(doc))
                configuration = {"mcpServers": {"notes": original}}

                # Independent issuer: implement the published encoding directly.
                def canonical(value):
                    return json.dumps(
                        value,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode()

                message = canonical(
                    ["mcp-radar/deployment-receipt/v2", doc, configuration]
                )
                openssl(
                    "dgst",
                    "-sha256",
                    "-sign",
                    "admin.pem",
                    "-out",
                    "signature",
                    message=message,
                )
                forbidden.extend(
                    [
                        signature_path.read_bytes(),
                        hashlib.sha256(canonical(configuration)).hexdigest().encode(),
                    ]
                )
                accepted = audit(original, verify_options)
                server = accepted["details"]["servers"][0]
                self.assertEqual(server["effectiveAuthorization"], "scoped")
                binding = server["verifiedGrants"][0]["deploymentBinding"]
                self.assertEqual(binding["kind"], "signed_full_config_v2")
                self.assertEqual(
                    binding["signatureSha256"],
                    hashlib.sha256(signature_path.read_bytes()).hexdigest(),
                )
                self.assertEqual(server["verifiedGrants"][0]["principal"], "qa")
                config_path.write_text(
                    json.dumps({"mcpServers": {"notes": replacement}})
                )
                self.cli("ingest", "config", config_path, *verify_options, expect=(2,))
                results.append(
                    {
                        "case": label,
                        "sameProjection": True,
                        "originalReport": accepted["reportId"],
                        "verifiedAuthorization": server["effectiveAuthorization"],
                        "binding": binding,
                        "changedDeploymentExit": 2,
                    }
                )
        for path in self.dir.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                for needle in forbidden:
                    self.assertNotIn(needle, data)
        if dest := os.environ.get("MCP_RADAR_PLAN_EVIDENCE"):
            with open(
                os.path.join(dest, "config-receipt-bindings.json"), "w"
            ) as output:
                json.dump(
                    {
                        "version": 2,
                        "cases": results,
                        "secretAndSignatureScan": "passed",
                    },
                    output,
                    indent=2,
                )
                output.write("\n")
