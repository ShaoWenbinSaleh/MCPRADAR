import base64
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_radar import npm


def archive(manifest, members=None):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as tar:
        for path, content in [
            ("package/package.json", json.dumps(manifest).encode()),
            *(members or []),
        ]:
            info = tarfile.TarInfo(path)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return raw.getvalue()


MANIFEST = {
    "name": "@fixture/notes",
    "version": "1.2.3",
    "bin": {"notes": "./index.js"},
}
CODE = b"""// readFile('ignored');
server.registerTool('read_note', {}, () => fs.readFile('a'));
process.env.SAMPLE;
// fs.writeFile('ignore');
"""


class NpmAuditTest(unittest.TestCase):
    def local(self, raw):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "input.tgz"
            file.write_bytes(raw)
            return npm.audit_npm(str(file))

    def test_documented_switches_alone_do_not_create_conditions(self):
        manifest = dict(MANIFEST, name="@modelcontextprotocol/server-filesystem", bin={"files": "dist/index.js"})
        result = self.local(archive(manifest, [
            ("package/dist/index.js", b'// --read-only --confine-roots'),
            ("package/dist/server.js", b'const help = "--read-only";'),
        ]))
        self.assertFalse(result.get("conditions"))
        self.assertEqual(result["coverage"]["static_source"], "partial")

    def test_first_archive_audit_with_evidence_without_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = Path(folder) / "marker"
            manifest = dict(MANIFEST, scripts={"postinstall": f"touch {marker}"})
            raw = archive(manifest, [("package/index.js", CODE)])
            result = self.local(raw)
            self.assertFalse(marker.exists())
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result["coverage"]["runtime"], "not_run")
        self.assertTrue(result["details"]["entrypoints"][0]["present"])
        self.assertEqual(result["details"]["toolDeclarations"][0]["name"], "read_note")
        self.assertEqual(
            [f["evidence"].get("line") for f in result["findings"]], [None, 2, 3]
        )
        self.assertNotIn(str(marker), json.dumps(result))

    def test_registry_resolves_name_verifies_integrity_and_matches_manifest(self):
        raw = archive(MANIFEST, [("package/index.js", CODE)])
        digest = base64.b64encode(hashlib.sha512(raw).digest()).decode()
        url = "https://registry.npmjs.org/@fixture/notes/-/fixture.tgz"
        meta = {**MANIFEST, "dist": {"tarball": url, "integrity": "sha512-" + digest}}
        for spec, endpoint in [
            ("@fixture/notes", "latest"),
            ("@fixture/notes@1.2.3", "1.2.3"),
        ]:
            with patch.object(
                npm, "_download", side_effect=[json.dumps(meta).encode(), raw]
            ) as download:
                result = npm.audit_npm(spec)
            self.assertEqual(
                download.call_args_list[0].args[0],
                npm._REGISTRY + "/@fixture%2Fnotes/" + endpoint,
            )
            self.assertEqual(result["source"]["version"], "1.2.3")
            self.assertEqual(result["coverage"]["manifest"], "complete")

        with patch.object(
            npm, "_download", side_effect=[json.dumps(meta).encode(), raw + b"changed"]
        ):
            result = npm.audit_npm("@fixture/notes")
        self.assertEqual(result["coverage"]["package_integrity"], "failed")
        self.assertEqual(result["coverage"]["archive"], "not_run")

    def test_malformed_manifest_fields_report_validation_errors(self):
        for field, value, reason in [
            ("scripts", [], "scripts"),
            ("dependencies", None, "dependencies"),
            ("bin", [], "bin"),
            ("bin", {"notes": 1}, "entry path"),
            ("main", False, "entry path"),
        ]:
            with self.subTest(field=field, value=value):
                result = self.local(archive({**MANIFEST, field: value}))
                self.assertEqual(result["coverage"]["manifest"], "failed")
                self.assertEqual(result["details"]["error"], f"Invalid manifest {reason}")

    def test_unsafe_archive_and_limits(self):
        result = self.local(archive(MANIFEST, [("package/../elsewhere", b"x")]))
        self.assertEqual(result["coverage"]["archive"], "failed")
        with patch.object(npm, "_EXPANDED_LIMIT", 256):
            result = self.local(archive(MANIFEST))
        self.assertEqual(result["coverage"]["archive"], "failed")

    def test_native_and_invalid_source_are_not_silently_clean(self):
        result = self.local(
            archive(
                MANIFEST,
                [("package/index.js", b"\xff"), ("package/addon.node", b"native")],
            )
        )
        self.assertEqual(result["coverage"]["static_source"], "partial")
        self.assertEqual(len(result["details"]["uninspectedMembers"]), 2)

    def test_corrupt_gzip_generates_report(self):
        raw = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + b"\xff" * 8
        result = self.local(raw)
        self.assertEqual(result["coverage"]["archive"], "failed")
        self.assertEqual(result["coverage"]["manifest"], "not_run")

    def test_end_to_end_npm_tarball_auth_chunk_and_credential_distinction(self):
        manifest = {
            "name": "@fixture/complex",
            "version": "1.0.0",
            "bin": {"complex": "dist/proxy.js"},
        }
        proxy = (
            b'import { start } from "./chunk.js";\n'
            b'import { req } from "./utils.js";\n'
            b"start(); req();\n"
        )
        chunk = (
            b'export function start() {\n'
            b'  const args = process.argv.slice(2);\n'
            b'  const allowHttp = args.includes("--allow-http");\n'
            b'  let unsafeDisableAuth = false;\n'
            b'  for (const a of args) a === "--unsafe-disable-auth" ? unsafeDisableAuth = !0 : null;\n'
            b'  const isLocal = url.hostname === "localhost";\n'
            b'  if (url.protocol === "http:" && !isLocal && !allowHttp) process.exit(1);\n'
            b'  if (!unsafeDisableAuth) app.use("/mcp", authMw);\n'
            b'  const tok = process.env.REQ_API_KEY;\n'
            b'  if (!tok) process.exit(1);\n'
            b'}\n'
        )
        utils = (
            b'export function req() {\n'
            b'  const headers = {};\n'
            b'  if (process.env.OPT_PAT) headers["Authorization"] = "Bearer " + process.env.OPT_PAT;\n'
            b'  return headers;\n'
            b'}\n'
        )
        result = self.local(
            archive(
                manifest,
                [
                    ("package/dist/proxy.js", proxy),
                    ("package/dist/chunk.js", chunk),
                    ("package/dist/utils.js", utils),
                ],
            )
        )
        self.assertEqual(result["coverage"]["installation_conditions"], "partial")
        joined = "\n".join(result.get("conditions", []))
        self.assertIn("--allow-http", joined)
        self.assertIn("--unsafe-disable-auth", joined)
        self.assertIn("REQ_API_KEY", joined)
        self.assertNotIn("OPT_PAT", joined)
        reqs = {r["variable"]: r for r in result["details"]["credentialRequirements"]}
        self.assertEqual(reqs["REQ_API_KEY"]["requirement"], "required")
        self.assertEqual(reqs["OPT_PAT"]["requirement"], "optional")
        self.assertEqual(reqs["OPT_PAT"]["tokenScope"], "unknown")
