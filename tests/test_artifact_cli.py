import tempfile
import unittest
from pathlib import Path

import test_workflow
from test_artifacts import tar, zip_bytes


class ArtifactWorkflow(unittest.TestCase):
    cli = test_workflow.Workflow.cli

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dir = self.root / "workspace"
        self.cli("init", self.dir)

    def test_extension_binary_and_python_via_isolation(self):
        inputs = [
            (
                "extension",
                "notes.mcpb",
                zip_bytes(
                    {
                        "manifest.json": b'{"name":"notes","server":{"type":"node","entry_point":"index.js"}}',
                        "index.js": b'server.tool("note", cb)',
                    }
                ),
                "entrypoint",
            ),
            (
                "pypi",
                "notes.tar.gz",
                tar(
                    {
                        "notes/PKG-INFO": b"Name: notes\nVersion: 1.0\n",
                        "notes/server.py": b"@mcp.tool()\ndef read(): return 1",
                    }
                ),
                "format_analysis",
            ),
        ]
        if Path("/usr/bin/true").is_file():
            inputs.append(
                (
                    "binary",
                    "true.bin",
                    Path("/usr/bin/true").read_bytes(),
                    "format_analysis",
                )
            )
        for kind, name, data, check in inputs:
            with self.subTest(kind=kind):
                file = self.root / name
                file.write_bytes(data)
                src = self.cli("ingest", kind, file, "--subject", "sample")
                report = self.cli("inspect", src["sourceId"])
                self.assertEqual(
                    report["coverage"][check], "complete", report["details"]
                )
                self.assertEqual(report["sourceKind"], kind)

    def test_package_config_assessment(self):
        import json

        from test_cli import npm_archive

        file = self.root / "mcp.tgz"
        npm_archive(file, self.root / "should-not-run")
        src = self.cli("ingest", "npm", file)
        audited = self.cli("inspect", src["sourceId"])
        config = self.root / "mcp.json"
        config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "test": {
                            "command": "npx",
                            "args": [
                                "mcp-radar-acceptance-example@9.0.0",
                                "--token",
                                "SecretABC",
                            ],
                        }
                    }
                }
            )
        )
        deployed = self.cli("inspect", self.cli("ingest", "config", config)["sourceId"])
        assessment = self.cli("assess", deployed["reportId"], audited["reportId"])
        self.assertEqual(
            assessment["details"]["servers"][0]["matches"][0]["relationship"],
            "release_version_mismatch",
        )
        self.assertEqual(assessment["action"], "review_current")
        self.assertFalse((self.root / "should-not-run").exists())

    def test_first_pypi_audit_reports_alternative_credential_sources(self):
        archive = self.root / "notes.tar.gz"
        archive.write_bytes(tar({
            "notes/PKG-INFO": b"Name: notes\nVersion: 1.0\n",
            "notes/cli.py": (
                b'import click, os\n'
                b'@click.option("--token", required=True, envvar="NOTES_TOKEN")\n'
                b'def main(token):\n'
                b'    if not os.getenv("NOTES_ACCOUNT"): raise ValueError()\n'
            ),
        }))
        report = self.cli("audit", "--kind", "pypi", archive, expect=(3,))
        self.assertEqual(report["coverage"]["installation_conditions"], "partial")
        reqs = {r["variable"]: r for r in report["details"]["credentialRequirements"]}
        self.assertEqual(reqs["NOTES_TOKEN"]["requirement"], "optional")
        self.assertEqual(reqs["NOTES_ACCOUNT"]["requirement"], "required")
        self.assertTrue(any("--token" in c and "NOTES_TOKEN" in c for c in report["conditions"]))
        for loc in reqs["NOTES_ACCOUNT"]["evidence"]:
            self.assertEqual((loc["member"], loc["line"]), ("notes/cli.py", 4))
