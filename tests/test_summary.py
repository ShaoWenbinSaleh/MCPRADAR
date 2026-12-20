"""Text summary, --fail-on exit policy, OCI retention priority and nested SDK handlers."""

import ast
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mcp_radar.artifacts import _py_explicit_tools, _py_imports
from mcp_radar.cli import main, verdict_exit
from mcp_radar.oci_stream import image_application_member
from mcp_radar.summary import summarize, text_summary


def report(action="use_with_conditions", coverage=None, findings=(), **extra):
    coverage = coverage or {"input": "complete", "static_source": "complete"}
    return {
        "source": {"kind": "npm", "name": "notes", "version": "1.0.0", "sha256": "ab" * 32},
        "coverage": coverage,
        "requiredChecks": sorted(coverage),
        "findings": list(findings),
        "conditions": ["Pass --read-only when starting this CLI to restrict scope."],
        "action": action,
        "details": {
            "toolDeclarations": [{"name": "read_note"}, {"name": "write_note"}],
            "credentialRequirements": [
                {"variable": "NOTES_TOKEN", "requirement": "required"},
                {"variable": "NOTES_URL", "requirement": "optional"},
            ],
        },
        "reportId": "r-test",
        **extra,
    }


class SummaryTests(unittest.TestCase):
    def test_summary_keeps_alternatives_and_escapes_control_characters(self):
        doc = report()
        doc["details"]["credentialRequirements"] = [
            {"variable": name, "requirement": "required", "anyOf": ["PRIMARY", "BACKUP"]}
            for name in ("PRIMARY", "BACKUP")
        ]
        unicode_name = "\u67e5\u8be2"
        doc["details"]["toolDeclarations"] = [{"name": unicode_name + "\nother\x1b[0m\u202e"}]
        text = text_summary(doc)
        self.assertIn("required:    (PRIMARY or BACKUP)", text)
        self.assertEqual(text.count("PRIMARY"), 1)
        self.assertIn(unicode_name + r"\nother\x1b[0m\u202e", text)
        self.assertNotIn("\x1b", text)

    def test_summary_matches_legacy_and_comparison_exit_checks(self):
        doc = report("insufficient_evidence", {"input": "complete", "extra": "not_applicable"})
        doc["coverage"]["serviceAttribution"] = "partial"
        self.assertEqual(verdict_exit(doc), 3)
        self.assertIn("extra: not_applicable - no reason recorded", text_summary(doc))
        self.assertIn("serviceAttribution: partial", text_summary(doc))
        comparison = {"observation": "comparison", "coverage": {"comparison": "partial"},
                      "action": "insufficient_evidence", "details": {"incomparableFields": ["scannerDigest"]}}
        text = text_summary(comparison)
        self.assertIn("comparison: partial", text)
        self.assertIn("scannerDigest", text)
        self.assertNotIn("0 object", text)
        comparison["details"] = {"installationChanges": [{"key": "TOKEN", "state": "modified"}],
                                 "metadataChanges": [{"field": "dependencies"}]}
        text = text_summary(comparison)
        self.assertIn("TOKEN (modified)", text)
        self.assertIn("dependencies", text)

    def test_deployment_assessment_uses_server_states(self):
        text = text_summary(report(source={"kind": "deployment", "configReport": "r-config"},
                                   details={"servers": [{"server": "notes", "state": "matched"}]}))
        self.assertIn("notes: matched", text)
        self.assertNotIn("None", text)
        self.assertNotIn("0 found", text)

    def test_text_summary_restates_report_fields(self):
        text = text_summary(
            report(
                "review_current",
                findings=[
                    {"title": "Release provenance requires review", "severity": "high"},
                    {"title": "Source indicator: filesystem_write (writeFile)", "severity": "informational"},
                ],
            )
        )
        self.assertIn("notes@1.0.0", text)
        self.assertIn("REVIEW NEEDED", text)
        self.assertIn("2 found: read_note, write_note", text)
        self.assertIn("[high] Release provenance requires review", text)
        self.assertIn("--read-only", text)
        self.assertIn("required:    NOTES_TOKEN", text)
        self.assertIn("optional:    NOTES_URL", text)
        self.assertIn("filesystem_write", text)
        self.assertIn("r-test", text)

    def test_incomplete_checks_are_explained(self):
        partial = summarize(report("insufficient_evidence", {"input": "complete", "static_source": "partial"}))
        self.assertEqual(partial["incomplete"][0][0], "static_source")
        self.assertIn("expected", partial["incomplete"][0][2])
        endpoint = {
            "source": {"kind": "url", "url": "https://example.invalid/mcp"},
            "coverage": {"initialize": "failed", "tools/list": "not_run", "prompts/list": "not_run"},
            "requiredChecks": ["initialize", "prompts/list", "tools/list"],
            "findings": [],
            "action": "insufficient_evidence",
            "details": {"objects": {}, "errors": {"initialize": {"reason": "authentication_required", "httpStatus": 401}}},
        }
        rows = summarize(endpoint)["incomplete"]
        self.assertEqual(rows[0], ("initialize", "failed", "authentication_required (HTTP 401)"))
        self.assertEqual(rows[1][0], "2 dependent checks")


class FailOnTests(unittest.TestCase):
    def test_output_must_differ_from_config_attachments(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "package.json"
            target.write_text("original")
            for option in ("--receipt-path", "--signature-path", "--trusted-key-path", "--launch-root"):
                with self.subTest(option=option), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    main(["audit", "--kind", "config", str(Path(tmp) / "mcp.json"),
                          option, tmp if option == "--launch-root" else str(target), "-o", str(target)])
                self.assertEqual(exc.exception.code, 2)
                self.assertEqual(target.read_text(), "original")

    def test_exit_policies(self):
        clean = report()
        incomplete = report("insufficient_evidence", {"input": "complete", "static_source": "partial"})
        review = report("review_current", {"input": "complete", "static_source": "partial"})
        self.assertEqual(verdict_exit(clean), 0)
        self.assertEqual(verdict_exit(incomplete), 3)
        self.assertEqual(verdict_exit(review), 3)
        self.assertEqual(verdict_exit(incomplete, "review"), 0)
        self.assertEqual(verdict_exit(review, "review"), 1)
        self.assertEqual(verdict_exit(report("review_upgrade"), "review"), 1)
        self.assertEqual(verdict_exit(review, "never"), 0)
        self.assertEqual(verdict_exit({"workspace": "/tmp"}, "review"), 0)

    def test_cli_text_format_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "mcp.json"
            config.write_text(json.dumps({"mcpServers": {"fs": {
                "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/tmp"]}}}))
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["audit", "--kind", "config", "--format", "text",
                             "--fail-on", "review", str(config)])
            self.assertEqual(code, 0)
            self.assertIn("USE WITH CONDITIONS", out.getvalue())
            self.assertIn("fs: npx npm:@modelcontextprotocol/server-filesystem@latest", out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                main(["audit", "--kind", "config", str(config)])
            self.assertEqual(json.loads(out.getvalue())["source"]["kind"], "config")


class OCIRetentionTests(unittest.TestCase):
    def test_application_members_are_prioritised(self):
        for name in (
            "app/server.py",
            "app/.venv/lib/python3.11/site-packages/mcp_server_fetch/server.py",
            "usr/local/lib/python3.12/site-packages/server/main.py",
            "usr/local/lib/node_modules/@org/server/index.js",
            "usr/local/bin/github-mcp-server",
            "server/github-mcp-server",
        ):
            self.assertTrue(image_application_member(name), name)
        for name in (
            "usr/bin/bash",
            "usr/lib/x86_64-linux-gnu/libc.so.6",
            "usr/local/lib/python3.12/os.py",
            "usr/local/lib/node_modules/npm/index.js",
            "usr/lib/python3/dist-packages/apt/__init__.py",
            "lib/x86_64-linux-gnu/libz.so.1",
            "etc/passwd",
        ):
            self.assertFalse(image_application_member(name), name)


class NestedSDKHandlerTests(unittest.TestCase):
    def test_low_level_handlers_inside_serve(self):
        code = '''
from mcp.server import Server
from mcp.types import Tool

async def serve():
    server = Server("notes")

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        return [Tool(name="lookup", description="d", inputSchema={})]

    @server.call_tool()
    async def call_tool(name, arguments):
        if name == "lookup":
            return open(arguments["path"]).read()
'''
        tree = ast.parse(code)
        tools = _py_explicit_tools(tree, "notes/server.py", _py_imports(tree))
        self.assertEqual([t["name"] for t in tools], ["lookup"])
        self.assertIn("handlerCallIndicators", tools[0])


if __name__ == "__main__":
    unittest.main()
