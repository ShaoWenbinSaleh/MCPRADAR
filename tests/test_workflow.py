"""Run the actual installed-style workflow, including isolation and revision races."""

from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

from mcp_radar.workspace import Workspace
from mcp_radar.compare import uri_key
from test_cli import example_endpoint

SRC = Path(__file__).resolve().parents[1] / "src"


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dir = self.root / "ws"
        self.cli("init", self.dir)

    def cli(self, *args, expect=(0, 3)):
        run = subprocess.run(
            [sys.executable, "-m", "mcp_radar", "-w", str(self.dir), *map(str, args)],
            env={**os.environ, "PYTHONPATH": str(SRC)},
            cwd=self.root,
            text=True,
            capture_output=True,
            timeout=35,
        )
        self.assertIn(run.returncode, expect, run.stderr)
        return json.loads(run.stdout) if run.stdout else {}

    def archive(self, name, version):
        p = self.root / (name + ".tgz")
        with tarfile.open(p, "w:gz") as tar:
            vals = {
                "package.json": json.dumps(
                    {
                        "name": "notes",
                        "version": version,
                        "bin": {"notes": "service.js"},
                    }
                ),
                "service.js": f'server.registerTool("{name}", {{}});',
            }
            for member, value in vals.items():
                info = tarfile.TarInfo("package/" + member)
                info.size = len(value)
                tar.addfile(info, io.BytesIO(value.encode()))
        return p

    def test_pinned_scan_compare_review(self):
        reports = []
        for name, ver in [("read", "1.0.0"), ("write", "1.1.0")]:
            p = self.archive(name, ver)
            src = self.cli("ingest", "npm", p, "--subject", "notes")
            self.assertEqual(src, self.cli("ingest", "npm", p, "--subject", "notes"))
            p.write_bytes(b"changed since ingest")
            reports.append(self.cli("inspect", src["sourceId"]))
        diff = self.cli("compare", reports[0]["reportId"], reports[1]["reportId"])
        self.assertEqual(diff["baseline"], reports[0]["reportId"])
        self.assertGreaterEqual(len(diff["details"]["changes"]), 2)
        self.assertEqual(reports[0]["serviceKey"], reports[1]["serviceKey"])
        decided = self.cli(
            "review",
            diff["reportId"],
            "--expected-revision",
            1,
            "--decision",
            "defer",
            "--reason",
            "check scope",
        )
        self.assertEqual(decided["revision"], 2)
        self.cli(
            "review",
            diff["reportId"],
            "--expected-revision",
            1,
            "--decision",
            "accept",
            "--reason",
            "stale",
            expect=(2,),
        )
        self.assertNotIn(
            "review", self.cli("report", diff["reportId"], "--revision", 1)
        )
        html = self.root / "report.html"
        self.cli("report", diff["reportId"], "--format", "html", "-o", html)
        self.assertIn("check scope", html.read_text())

    def test_projection_only(self):
        p = self.root / "mcp.json"
        p.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "notes": {
                            "command": "npx",
                            "args": ["-y", "notes@1.0.1", "--token", "SecretABC"],
                            "env": {"KEY": "SecretXYZ"},
                        }
                    }
                }
            )
        )
        src = self.cli("ingest", "config", p)
        report = self.cli("inspect", src["sourceId"])
        self.assertIn("notes", json.dumps(report))
        for file in self.dir.rglob("*"):
            if file.is_file():
                self.assertNotIn(b"SecretABC", file.read_bytes())
                self.assertNotIn(b"SecretXYZ", file.read_bytes())

    def test_remote_snapshots_and_context(self):
        with example_endpoint() as (url, calls):
            src = self.cli("ingest", "endpoint", url)
            a = self.cli("observe", src["sourceId"])
            b = self.cli("observe", src["sourceId"])
        self.assertNotEqual(a["reportId"], b["reportId"])
        diff = self.cli("compare", a["reportId"], b["reportId"])
        self.assertEqual(diff["details"]["changes"], [])
        self.assertNotIn("tools/call", calls)

    def test_leases_and_grant_revoke(self):
        ws = Workspace(self.dir)
        self.addCleanup(ws.db.close)
        with ws.lease("test") as token:
            with self.assertRaises(ValueError), ws.lease("test"):
                pass
            ws.db.execute("UPDATE jobs SET expires=0")
            with self.assertRaises(ValueError):
                ws.fence("test", token)
            with ws.lease("test") as new:
                ws.fence("test", new)
        p = self.archive("read", "1.0.0")
        src = self.cli("ingest", "npm", p)
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        grant = self.cli(
            "grant", src["sourceId"], "--profile", "notes", "--expires", future
        )
        self.assertTrue(self.cli("revoke", grant["grantId"])["revoked"])
        refused = self.cli(
            "observe",
            src["sourceId"],
            "--transport",
            "stdio",
            "--profile",
            "notes",
            "--grant",
            grant["grantId"],
            expect=(4,),
        )
        self.assertEqual(refused["requiredChecks"], ["runtime"])
        self.assertEqual(refused["coverage"], {"runtime": "not_run"})
        self.assertNotIn("guestOS", refused["context"])

    def test_killed_process_cannot_commit_after_lease_recovery(self):
        script = (
            "import sys,time\nfrom mcp_radar.workspace import Workspace\n"
            "ws=Workspace(sys.argv[1])\nwith ws.lease('shared') as token:\n"
            " print(token,flush=True)\n time.sleep(60)\n"
        )
        holder = subprocess.Popen(
            [sys.executable, "-c", script, str(self.dir)],
            env={**os.environ, "PYTHONPATH": str(SRC)},
            stdout=subprocess.PIPE,
            text=True,
        )
        ws = Workspace(self.dir)
        self.addCleanup(ws.db.close)
        try:
            old = holder.stdout.readline().strip()
            self.assertTrue(old)
            with self.assertRaises(ValueError), ws.lease("shared"):
                pass
        finally:
            holder.kill()
            holder.wait(timeout=5)
            holder.stdout.close()
        # Advance the persisted deadline instead of sleeping through the full TTL.
        ws.db.execute(
            "UPDATE jobs SET expires=? WHERE key='shared'", (time.time() - 1,)
        )
        with ws.lease("shared") as replacement:
            with ws.transaction():
                with self.assertRaises(ValueError):
                    ws.fence("shared", old)
                ws.fence("shared", replacement)
                ws.event("winner", {"token": replacement})
        self.assertEqual(
            ws.db.execute(
                "SELECT COUNT(*) FROM events WHERE operation='winner'"
            ).fetchone()[0],
            1,
        )

    def test_uri_keys(self):
        self.assertEqual(
            uri_key("HTTPS://{Domain}/%7e{?Query}"), "https://{Domain}/~{?Query}"
        )
        self.assertEqual(
            uri_key("HTTPS://Example.COM/a/./b/../%2f"), "https://example.com/a/%2F"
        )
        self.assertNotEqual(uri_key("example:/a/"), uri_key("example:/a"))

    def test_backup_and_restore_preserve_revisions_but_expire_grants(self):
        file = self.archive("read", "1.0.0")
        src = self.cli("ingest", "npm", file)
        scan = self.cli("inspect", src["sourceId"])
        reviewed = self.cli(
            "review",
            scan["reportId"],
            "--expected-revision",
            1,
            "--decision",
            "defer",
            "--reason",
            "pending evidence",
        )
        future = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        grant = self.cli(
            "grant", src["sourceId"], "--profile", "fixture", "--expires", future
        )
        snapshot, recovered = self.root / "backup", self.root / "restore"
        self.cli("backup", snapshot)
        self.cli("restore", snapshot, recovered)
        self.cli("restore", snapshot, recovered, expect=(2,))
        ws = Workspace(recovered)
        self.addCleanup(ws.db.close)
        self.assertEqual(ws.report(scan["reportId"]), reviewed)
        self.assertEqual(ws.report(scan["reportId"], 1), scan)
        self.assertTrue(ws.get_grant(grant["grantId"])["revoked"])
        self.assertEqual((ws.blobs / src["digest"]).read_bytes(), file.read_bytes())
        if os.name == "posix":
            self.assertEqual(recovered.stat().st_mode & 0o077, 0)

    def test_incomplete_snapshot_remains_unmodified_and_restore_can_retry(self):
        import sqlite3

        snapshot, dest = self.root / "backup", self.root / "restored"
        self.cli("backup", snapshot)
        db_path = snapshot / "radar.sqlite3"
        db = sqlite3.connect(db_path)
        try:
            schema, = db.execute("SELECT sql FROM sqlite_master WHERE name='reports'").fetchone()
            db.execute("DROP TABLE reports")
            db.commit()
            self.cli("restore", snapshot, dest, expect=(2,))
            self.assertFalse(dest.exists())
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='reports'").fetchone())
            db.execute(schema)
            db.commit()
        finally:
            db.close()
        self.cli("restore", snapshot, dest)

    def test_export_exit_code_uses_required_coverage(self):
        ws = Workspace(self.dir)
        self.addCleanup(ws.db.close)
        for coverage, required, expected in [
            ({"input": "complete", "runtime": "partial"}, ["input"], 0),
            ({"input": "complete"}, ["input", "manifest"], 3),
            ({"input": "complete", "manifest": "not_applicable"}, ["input", "manifest"], 3),
            ({"input": "complete", "serviceAttribution": "partial"}, ["input"], 3),
            ({"comparison": "partial"}, None, 3),
        ]:
            with self.subTest(coverage=coverage, required=required):
                report = {"coverage": coverage, "observation": "first_seen", "source": {},
                          "action": "review_current", "details": {}}
                if required is not None:
                    report["requiredChecks"] = required
                saved = ws.save_report(report)
                result = self.cli("report", saved["reportId"], expect=(expected,))
                self.assertEqual(result["coverage"], coverage)
