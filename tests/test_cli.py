"""First-use acceptance tests. Run the public command in a new directory each time."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"


@contextmanager
def example_endpoint(status=200):
    methods = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = request["method"]
            methods.append(method)
            if status != 200:
                self.send_error(status)
                return
            if method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                result = {
                    "protocolVersion": request["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "acceptance", "version": "1.0"},
                }
            elif method == "tools/list":
                result = {
                    "tools": [
                        {
                            "name": "lookup_public_note",
                            "description": "Look up a public note <fixture>.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"access_token": {"type": "string"}},
                                "required": ["access_token"],
                            },
                        }
                    ]
                }
            else:
                self.send_error(400, "Unexpected operation")
                return
            data = json.dumps(
                {"jsonrpc": "2.0", "id": request["id"], "result": result}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/mcp", methods
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def npm_archive(path, marker):
    manifest = {
        "name": "mcp-radar-acceptance-example",
        "version": "1.0.0",
        "bin": {"mcp-example": "dist/server.js"},
        "scripts": {"postinstall": 'echo called > "' + str(marker) + '"'},
    }
    files = {
        "package/package.json": json.dumps(manifest),
        "package/dist/server.js": "// example entry",
    }
    with tarfile.open(path, "w:gz") as archive:
        for name, content in files.items():
            data = content.encode()
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))


class FirstAuditCLI(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def run_cli(self, target, output_format="json"):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = env["NO_PROXY"]
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "mcp_radar",
                "audit",
                str(target),
                "--format",
                output_format,
            ],
            cwd=self.directory,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

    def json_report(self, run):
        self.assertIn(run.returncode, (0, 3), run.stderr)
        report = json.loads(run.stdout)
        for field, kind in (
            ("source", dict),
            ("coverage", dict),
            ("findings", list),
            ("details", dict),
            ("action", str),
        ):
            self.assertIsInstance(report[field], kind, field)
        self.assertTrue(report["coverage"])
        self.assertEqual(report["observation"], "first_seen")
        self.assertIsNone(report["baseline"])
        return report

    def test_url_only_identifies_current_tool_without_calling_it(self):
        with example_endpoint() as (url, methods):
            report = self.json_report(self.run_cli(url))
        self.assertEqual(
            methods, ["initialize", "notifications/initialized", "tools/list"]
        )
        self.assertIn("lookup_public_note", json.dumps(report))
        self.assertTrue(
            report["findings"],
            "required credential should produce a declaration finding",
        )

    def test_url_requiring_authentication_has_a_partial_report(self):
        with example_endpoint(status=401) as (url, methods):
            run = self.run_cli(url)
            report = self.json_report(run)
        self.assertEqual(run.returncode, 3)
        self.assertEqual(report["action"], "insufficient_evidence")
        self.assertNotIn("tools/list", methods)

    def test_local_tarball_first_report_without_running_install_hook(self):
        marker = self.directory / "postinstall-ran"
        path = self.directory / "fixture.tgz"
        npm_archive(path, marker)
        report = self.json_report(self.run_cli(path))
        self.assertIn(hashlib.sha256(path.read_bytes()).hexdigest(), json.dumps(report))
        self.assertIn("postinstall", json.dumps(report["findings"]))
        self.assertFalse(marker.exists())
        html = self.run_cli(path, "html")
        self.assertIn(html.returncode, (0, 3), html.stderr)
        self.assertIn("Content-Security-Policy", html.stdout)
        self.assertIn("postinstall", html.stdout)
        self.assertFalse(marker.exists())

    def test_output_creates_nested_parent_directory(self):
        path = self.directory / "fixture.tgz"
        npm_archive(path, self.directory / "marker")
        nested = self.directory / "reports" / "nested" / "out.json"
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        run = subprocess.run(
            [sys.executable, "-m", "mcp_radar", "audit", str(path), "-o", str(nested)],
            cwd=self.directory,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertIn(run.returncode, (0, 3), run.stderr)
        self.assertTrue(nested.exists())
        self.assertIn("source", json.loads(nested.read_text()))


if __name__ == "__main__":
    unittest.main()
