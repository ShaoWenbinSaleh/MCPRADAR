"""Acceptance branches from A1–C2 that require lifecycles or paired fixtures."""

import base64
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_artifacts import asar, tar, zip_bytes

from mcp_radar.acquisition import acquire
from mcp_radar.artifacts import audit_artifact
from mcp_radar.compare import compare_reports
from mcp_radar.js_analysis import analyze_js
from mcp_radar.pipeline import build_scan, ingest, inspect_source
from mcp_radar.workspace import Workspace


class FormatAcceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_moving_tag_keeps_commit_and_submodule_reference(self):
        repo = self.root / "repo"
        repo.mkdir()

        def git(*args):
            return (
                subprocess.check_output(
                    [
                        "git",
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "user.name=Fixture",
                        "-c",
                        "user.email=fixture@example.invalid",
                        *args,
                    ],
                    cwd=repo,
                    stderr=subprocess.DEVNULL,
                )
                .decode()
                .strip()
            )

        git("init", "-q")
        (repo / "service.py").write_text("@mcp.tool()\ndef read(): pass")
        git("add", "service.py")
        git("commit", "-qm", "first")
        git("tag", "audit")
        first = acquire("git", str(repo) + "#audit", self.root / "a")
        git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            first["immutableRef"],
            "vendor/component",
        )
        git("commit", "-qm", "pin component")
        git("tag", "-f", "audit")
        second = acquire("git", str(repo) + "#audit", self.root / "b")
        self.assertNotEqual(first["immutableRef"], second["immutableRef"])
        self.assertEqual(
            second["submoduleReferences"],
            [
                {
                    "member": "vendor/component",
                    "commit": first["immutableRef"],
                    "state": "not_acquired",
                }
            ],
        )

    def test_js_ts_and_python_read_write_pairs(self):
        for suffix, param in (("js", "args"), ("ts", "args: Input")):
            for extra in ("", "fs.writeFileSync(args.file,args.value);"):
                src = f'function read({param}) {{\nfs.readFileSync(args.file);\n{extra}\n}}\nserver.tool("note", {{}}, read);'
                report = analyze_js(src, "service." + suffix)
                if report["parser"]["state"] == "not_run":
                    self.skipTest("JS/TS grammars optional")
                calls = report["toolDeclarations"][0]["handlerCallIndicators"]
                self.assertEqual(
                    calls,
                    [{"callee": "fs.readFileSync", "line": 2}]
                    + ([{"callee": "fs.writeFileSync", "line": 3}] if extra else []),
                )
            dynamic = analyze_js(
                "server.tool(dynamicName(),{},handler);", "service." + suffix
            )
            self.assertEqual(dynamic["toolDeclarations"], [])
        for mode, op in (("r", "filesystem_read"), ("w", "filesystem_write")):
            path = self.root / "src.tgz"
            path.write_bytes(
                tar(
                    {
                        "main.py": f'@tool()\ndef note():\n return open("x","{mode}")'.encode()
                    }
                )
            )
            report = audit_artifact("source", path)
            self.assertEqual(
                report["details"]["toolDeclarations"][0]["handlerCallIndicators"],
                [{"callee": "open", "line": 3, "operation": op}],
            )

    def test_distributions_scope_native_digest_and_build_hook(self):
        native = bytes.fromhex("cffaedfe") + bytes.fromhex("0c000001") + bytes(24)
        wheel = {
            "notes.so": native,
            "notes-1.dist-info/METADATA": b"Name: notes\nVersion: 1\n",
        }
        record = "notes-1.dist-info/RECORD"
        wheel[record] = (
            "".join(
                f"{p},sha256={base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip('=')},{len(b)}\n"
                for p, b in wheel.items()
            ).encode()
            + (record + ",,\n").encode()
        )
        marker = self.root / "hook-ran"
        source = tar(
            {
                "notes/PKG-INFO": b"Name: notes\nVersion: 1\n",
                "notes/setup.py": f"open({str(marker)!r}, 'w')".encode(),
            }
        )
        ws = Workspace(self.root / "ws", create=True)
        self.addCleanup(ws.db.close)
        subjects = []
        for name, data, fmt in (
            ("notes-1-py3-none-any.whl", zip_bytes(wheel), "wheel"),
            ("notes-1.tar.gz", source, "sdist"),
        ):
            p = self.root / name
            p.write_bytes(data)
            s = ingest(ws, "pypi", str(p), "notes")
            r = inspect_source(ws, s)
            self.assertEqual(r["source"]["format"], fmt)
            scan = build_scan(ws, s, r)
            self.assertEqual(scan["projectId"], "notes")
            self.assertEqual(s["subjectId"], scan["subjectId"])
            subjects.append(scan["subjectId"])
            if fmt == "wheel":
                self.assertEqual(
                    r["details"]["components"][0]["sha256"],
                    hashlib.sha256(native).hexdigest(),
                )
            else:
                self.assertTrue(any("setup.py" in json.dumps(f) for f in r["findings"]))
        self.assertFalse(marker.exists())
        self.assertEqual(len(set(subjects)), 2)

    def test_immutable_snapshot_of_standalone_asar_companion(self):
        js = b'server.tool("note",{},function(){});'
        target = self.root / "app.asar"
        target.write_bytes(asar(js, external=True))
        side = self.root / "app.asar.unpacked"
        side.mkdir()
        sample = b"static-bytes"
        self.assertEqual(len(sample), 12)
        (side / "prebuilt.node").write_bytes(sample)
        ws = Workspace(self.root / "ws", create=True)
        self.addCleanup(ws.db.close)
        seen = ingest(ws, "extension", str(target))
        (side / "prebuilt.node").unlink()
        fixed = inspect_source(ws, seen)
        self.assertEqual(fixed["coverage"]["asar_index"], "complete")
        self.assertEqual(
            fixed["details"]["components"][0]["sha256"],
            hashlib.sha256(sample).hexdigest(),
        )
        missing = inspect_source(ws, ingest(ws, "extension", str(target)))
        self.assertEqual(missing["coverage"]["asar_index"], "partial")

    def test_vsix_and_mcpb_evidence_pointers(self):
        for ext, files, pointer in (
            (
                "vsix",
                {
                    "extension/package.json": b'{"name":"notes","main":"main.js","contributes":{"commands":[{"command":"notes.read"}],"configuration":{"properties":{"notes.confirm":{"type":"boolean"}}}}}',
                    "extension.vsixmanifest": b'<PackageManifest><Metadata><Identity TargetPlatform="win32-x64"/></Metadata></PackageManifest>',
                },
                "/main",
            ),
            (
                "mcpb",
                {
                    "manifest.json": b'{"name":"notes","server":{"type":"node","entry_point":"main.js"}}'
                },
                "/server/entry_point",
            ),
        ):
            for present in (False, True):
                members = dict(files)
                if present:
                    members["extension/main.js" if ext == "vsix" else "main.js"] = b""
                p = self.root / ("bundle." + ext)
                p.write_bytes(zip_bytes(members))
                r = audit_artifact("extension", p)
                self.assertEqual(
                    r["details"]["entrypoints"][0]["evidence"]["pointer"], pointer
                )
                self.assertEqual(
                    r["coverage"]["entrypoint"], "complete" if present else "partial"
                )
                if ext == "vsix":
                    self.assertEqual(r["details"]["targetPlatform"], "win32-x64")
                    self.assertEqual(
                        r["details"]["commands"][0]["command"], "notes.read"
                    )
                    self.assertEqual(r["details"]["configNames"], ["notes.confirm"])

    def test_source_bin_and_embedded_npm(self):
        package = b'{"name":"demo","version":"1.0.0","bin":{"demo":"start.js"},"scripts":{"postinstall":"synthetic"}}'
        entries = {
            "package.json": package,
            "start.js": b'server.tool("read",{},() => 1)',
        }
        target = self.root / "project.tar.gz"
        target.write_bytes(tar(entries))
        source = audit_artifact("git", target)
        self.assertEqual(
            source["details"]["entrypoints"][0]["evidence"]["pointer"], "/bin/demo"
        )
        pkg = tar({"package/" + k: v for k, v in entries.items()})
        target = self.root / "desk.mcpb"
        target.write_bytes(
            zip_bytes(
                {
                    "package.tgz": pkg,
                    "manifest.json": b'{"name":"demo","server":{"type":"node","entry_point":"index.js"}}',
                    "index.js": b"",
                }
            )
        )
        nested = audit_artifact("extension", target)["details"]["nestedDistributions"][
            0
        ]
        self.assertEqual(nested["source"]["format"], "npm")
        self.assertEqual(nested["sha256"], hashlib.sha256(pkg).hexdigest())
        self.assertEqual(nested["details"]["lifecycleHooks"], ["postinstall"])
        self.assertEqual(
            nested["details"]["toolDeclarations"][0]["evidence"]["member"],
            "package.tgz!/package/start.js",
        )

    def test_npm_upgrade_writing_tool_and_install_hook(self):
        ws = Workspace(self.root / "ws", create=True)
        self.addCleanup(ws.db.close)
        scans = []
        for version in ("1.0.0", "1.1.0"):
            manifest = {
                "name": "@fixture/notes",
                "version": version,
                "bin": {"notes": "notes.js"},
            }
            code = 'server.tool("read_note",{},async(args)=>{return fs.readFileSync(args.path);});'
            if version == "1.1.0":
                manifest["scripts"] = {"postinstall": "node should-never-run.js"}
                code += 'server.tool("write_note",{},async(args)=>{fs.writeFileSync(args.path,args.value);});'
            f = self.root / (version + ".tgz")
            f.write_bytes(
                tar(
                    {
                        "package/package.json": json.dumps(manifest).encode(),
                        "package/notes.js": code.encode(),
                    }
                )
            )
            src = ingest(ws, "npm", str(f), "notes")
            raw = inspect_source(ws, src)
            scans.append(ws.save_report(build_scan(ws, src, raw)))
        finding = next(f for f in scans[1]["findings"] if "postinstall" in f["title"])
        self.assertEqual(finding["evidence"]["phase"], "installation")
        diff = compare_reports(*scans)
        change = next(
            c
            for c in diff["details"]["changes"]
            if any(x["key"] == "write_note" for x in c["new"])
        )
        self.assertEqual(change["new"][0]["kind"], "tools")
        self.assertIn("writeFileSync", str(change["new"][0]["attributes"]))
