"""Static fixture packages; no build scripts or contained programs are launched."""

import base64
import hashlib
import io
import json
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from mcp_radar.artifacts import audit_artifact


def tar(files, mode="w:gz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for n, d in files.items():
            archive.writestr(n, d)
    return buf.getvalue()


def asar(data, name="index.js", external=False):
    files = {name: {"size": len(data), "offset": "0"}}
    if external:
        files["prebuilt.node"] = {"unpacked": True, "size": 12}
    desc = json.dumps({"files": files}).encode()
    padded = (len(desc) + 3) // 4 * 4
    return (
        struct.pack("<IIII", 4, padded + 8, padded + 4, len(desc))
        + desc
        + bytes(padded - len(desc))
        + data
    )


class ArtifactTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def audit(self, kind, name, data):
        file = self.root / name
        file.write_bytes(data)
        return audit_artifact(kind, file)

    def test_source_tar_and_directory(self):
        py = b'@mcp.tool(name="read_note")\ndef read():\n return open("note").read()\n'
        files = {
            "server.py": py,
            "a.js": b'server.registerTool("info", {}, cb)',
            "a.go": b'package main\nfunc f(){os.ReadFile("x")}',
            "lib.rs": b'fn f(){std::fs::read("x");}',
            "app.swift": b"let x=FileManager.default.homeDirectoryForCurrentUser",
        }
        src = self.root / "src"
        src.mkdir()
        for k, v in files.items():
            (src / k).write_bytes(v)
        (src / ".env").write_text("TEST_SENTINEL_SECRET")
        for r in [
            audit_artifact("source", src),
            self.audit("git", "files.tgz", tar(files)),
        ]:
            self.assertEqual(r["coverage"]["format_analysis"], "complete")
            self.assertEqual(len(r["details"]["languages"]), 5)
            self.assertEqual(
                {t["name"] for t in r["details"]["toolDeclarations"]},
                {"read_note", "info"},
            )
            self.assertNotIn("TEST_SENTINEL_SECRET", json.dumps(r))
            self.assertTrue(any("open" in i["title"] for i in r["findings"]))

    def test_mixed_source_entrypoints_preserve_both_credential_sets(self):
        for suffix in ("js", "ts"):
            with self.subTest(suffix=suffix):
                result = self.audit("git", "mixed.tgz", tar({
                    "package.json": json.dumps({"bin": {"js": "start." + suffix}}).encode(),
                    "start." + suffix: b'if (!process.env.JS_TOKEN) process.exit(1);',
                    "pyproject.toml": b'[project.scripts]\npy="notes:main"',
                    "notes.py": b'import os\nkey = os.environ["PY_TOKEN"]',
                }))
                self.assertEqual(result["coverage"]["format_analysis"], "complete")
                creds = result["details"]["credentialRequirements"]
                self.assertEqual({row["variable"]: row["requirement"] for row in creds},
                                 {"PY_TOKEN": "required", "JS_TOKEN": "required"})
                self.assertEqual(len(result["conditions"]), 2)

    def test_test_tools_have_separate_inventory_even_with_same_name(self):
        source = b'@mcp.tool()\ndef read():\n return open("x")'
        result = self.audit("git", "repo.tgz", tar({"src/a.py": source, "tests/a.py": source}))
        details = result["details"]
        self.assertEqual([x["evidence"]["member"] for x in details["toolDeclarations"]], ["src/a.py"])
        self.assertEqual([x["evidence"]["member"] for x in details["testToolDeclarations"]], ["tests/a.py"])
        self.assertEqual([x["sourceContext"] for x in result["findings"] if "sourceContext" in x], ["test"])

    def test_manifest_tools_keep_indices_on_malformed_sibling(self):
        manifest = {"server": {"type": "node", "entry_point": "index.js"},
                    "tools": [None, {"name": "declared"}]}
        data = zip_bytes({"manifest.json": json.dumps(manifest).encode(), "index.js": b""})
        result = self.audit("extension", "demo.mcpb", data)
        self.assertEqual(result["coverage"]["manifest_tools"], "partial")
        tool, = result["details"]["toolDeclarations"]
        self.assertEqual(tool["evidence"], {"layer": "declaration", "member": "manifest.json", "pointer": "/tools/1/name"})

    def test_wheel_integrity(self):
        base = "notes-1.dist-info/"
        files = {
            base
            + "METADATA": b"Name: notes\nVersion: 1\nRequires-Dist: example (>=1)\n",
            base + "entry_points.txt": b"[console_scripts]\nnotes = notes:main\n",
            "notes.py": b'print("ok")',
        }
        record = base + "RECORD"
        lines = []
        for k, v in files.items():
            digest = (
                base64.urlsafe_b64encode(hashlib.sha256(v).digest())
                .decode()
                .rstrip("=")
            )
            lines.append(f"{k},sha256={digest},{len(v)}")
        files[record] = ("\n".join([*lines, record + ",,"]) + "\n").encode()
        r = self.audit("wheel", "notes.whl", zip_bytes(files))
        self.assertEqual(r["coverage"]["record_integrity"], "complete")
        self.assertEqual(r["details"]["dependencies"], ["example"])
        self.assertEqual(r["details"]["entrypoints"]["notes"], "notes:main")
        files["notes.py"] += b"changed"
        r = self.audit("wheel", "notes.whl", zip_bytes(files))
        self.assertEqual(r["coverage"]["format_analysis"], "failed")
        self.assertEqual(r["coverage"]["record_integrity"], "failed")

    def test_distribution_identity_must_be_unambiguous(self):
        for files in [
            {"notes/PKG-INFO": b"Name: notes\n"},
            {"notes/PKG-INFO": b"Name: notes\nName: other\nVersion: 1\n"},
            {"a/PKG-INFO": b"Name: a\nVersion: 1\n", "b/PKG-INFO": b"Name: b\nVersion: 1\n"},
            {"notes-1.dist-info/METADATA": b"Name: a\nVersion: 1\nVersion: 2\n"},
        ]:
            with self.subTest(files=files):
                result = self.audit("pypi", "bad.zip", zip_bytes(files))
                self.assertEqual(result["coverage"]["format_analysis"], "failed")
                self.assertNotIn("name", result["source"])

    def test_sdist_build_metadata(self):
        files = {
            "notes-1/PKG-INFO": b"Name: notes\nVersion: 1\n",
            "notes-1/pyproject.toml": b'[build-system]\nbuild-backend="example"\nbackend-path=["."]',
            "notes-1/setup.py": b'raise RuntimeError("must not execute")',
        }
        r = self.audit("sdist", "notes.tar.gz", tar(files))
        self.assertEqual(r["source"]["format"], "sdist")
        self.assertEqual(r["details"]["buildBackend"], "example")
        self.assertEqual(len(r["findings"]), 2)

    def test_oci(self):
        files = {}

        def blob(data):
            d = hashlib.sha256(data).hexdigest()
            files["blobs/sha256/" + d] = data
            return {"size": len(data), "digest": "sha256:" + d}

        first = blob(tar({"old.js": b's.tool("old", cb)'}))
        second = blob(tar({".wh.old.js": b"", "new.js": b's.tool("new", cb)'}))
        config = blob(
            json.dumps(
                {
                    "os": "linux",
                    "architecture": "amd64",
                    "config": {"Entrypoint": ["/new.js"], "Env": ["KEY=SECRET_TEST"]},
                }
            ).encode()
        )
        manifest = blob(
            json.dumps(
                {"schemaVersion": 2, "config": config, "layers": [first, second]}
            ).encode()
        )
        nested = blob(
            json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode()
        )
        files["index.json"] = json.dumps(
            {"schemaVersion": 2, "manifests": [nested]}
        ).encode()
        r = self.audit("oci", "image.tar", tar(files, "w:"))
        self.assertEqual(r["coverage"]["oci_layers"], "complete")
        self.assertEqual(r["details"]["platforms"][0]["entrypointState"], "present")
        self.assertEqual([t["name"] for t in r["details"]["toolDeclarations"]], ["new"])
        self.assertNotIn("SECRET_TEST", json.dumps(r))
        trace = r["details"]["platforms"][0]["layerHistory"]
        self.assertEqual(
            trace[1]["displaced"],
            [
                {
                    "member": "old.js",
                    "previousLayer": first["digest"],
                    "sha256": hashlib.sha256(b's.tool("old", cb)').hexdigest(),
                    "change": "removed",
                }
            ],
        )
        # Outer ZIP and ordinary tar layouts must feed the same authenticated layers.
        zipped = self.audit("oci", "layout.zip", zip_bytes(files))
        self.assertEqual(zipped["details"]["platforms"], r["details"]["platforms"])
        from unittest.mock import patch

        # Both layers separately fit; their actual decompressed tar blocks do not.
        with patch("mcp_radar.oci_stream.EXPANDED_LIMIT", 15000):
            over = self.audit("oci", "layout.tar", tar(files))
        self.assertEqual(over["coverage"]["format_analysis"], "failed")
        self.assertIn("budget", over["details"]["error"]["reason"])
        files["blobs/sha256/" + config["digest"][7:]] = b"invalid"
        self.assertEqual(
            self.audit("oci", "image.tar", tar(files))["coverage"]["format_analysis"],
            "failed",
        )

    def test_oci_large_base_image_and_whiteouts(self):
        # Real base images exceed the 5,000-member source budget; they must still parse,
        # and opaque / per-file whiteouts must remove exactly the covered paths.
        files = {}

        def blob(data):
            d = hashlib.sha256(data).hexdigest()
            files["blobs/sha256/" + d] = data
            return {"size": len(data), "digest": "sha256:" + d}

        base = {f"usr/lib/python3/m{i}.txt": b"x" for i in range(6000)}
        base.update({"opt/old/a.txt": b"a", "opt/old/sub/b.txt": b"b",
                     "opt/oldish.txt": b"keep", "srv/gone": b"g",
                     "srv/gone2.txt": b"keep"})
        first = blob(tar(base))
        second = blob(tar({
            "opt/old/.wh..wh..opq": b"",
            "opt/old/new.txt": b"n",
            "srv/.wh.gone": b"",
            "app/server.js": b's.tool("large", cb)',
        }))
        config = blob(json.dumps({"os": "linux", "architecture": "amd64",
                                  "config": {"Entrypoint": ["/app/server.js"]}}).encode())
        manifest = blob(json.dumps({"schemaVersion": 2, "config": config,
                                    "layers": [first, second]}).encode())
        files["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode()
        r = self.audit("oci", "big.tar", tar(files, "w:"))
        self.assertEqual(r["coverage"]["oci_layers"], "complete")
        platform = r["details"]["platforms"][0]
        self.assertEqual(platform["entrypointState"], "present")
        # 6000 + opt/old/new.txt + opt/oldish.txt + srv/gone2.txt + app/server.js
        self.assertEqual(platform["effectiveFileCount"], 6004)
        removed = {d["member"] for d in platform["layerHistory"][1]["displaced"]}
        self.assertEqual(removed, {"opt/old/a.txt", "opt/old/sub/b.txt", "srv/gone"})
        self.assertEqual([t["name"] for t in r["details"]["toolDeclarations"]], ["large"])

    def test_archives_and_asar(self):
        js = b'server.tool("status", cb)'
        content = asar(js, external=True)
        r = self.audit("asar", "x.asar", content)
        self.assertEqual(r["coverage"]["asar_index"], "partial")
        self.assertEqual(r["details"]["toolDeclarations"][0]["name"], "status")
        for ext in ("mcpb", "dxt", "vsix"):
            if ext == "vsix":
                files = {
                    "extension/package.json": b'{"name":"test","main":"x.asar"}',
                    "extension/x.asar": content,
                }
            else:
                files = {
                    "manifest.json": b'{"name":"test","server":{"entry_point":"x.asar","type":"node"}}',
                    "x.asar": content,
                }
            r = self.audit("extension", "test." + ext, zip_bytes(files))
            self.assertEqual(r["coverage"]["entrypoint"], "complete")
            self.assertEqual(r["details"]["toolDeclarations"][0]["name"], "status")
            r = self.audit(
                "extension",
                "test." + ext,
                zip_bytes({next(iter(files)): next(iter(files.values()))}),
            )
            self.assertEqual(r["coverage"]["entrypoint"], "partial")

    def test_binary_profiles(self):
        macho = bytes.fromhex("cffaedfe") + struct.pack(
            "<IIIIIII", 0x100000C, 0, 2, 0, 0, 0, 0
        )
        universal = (
            bytes.fromhex("cafebabe")
            + struct.pack(">IIIIII", 1, 0x100000C, 0, 28, len(macho), 0)
            + macho
        )
        r = self.audit("native", "macho", universal)
        self.assertEqual(r["details"]["binary"]["slices"][0]["arch"], "arm64")
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<H", elf, 18, 62)
        elf.extend(b"/$bunfs/")
        r = self.audit("native", "linux", elf)
        self.assertEqual(r["details"]["binary"]["packerIndicators"][0]["name"], "Bun")
        pe = bytearray(100)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 60, 64)
        pe[64:68] = b"PE\0\0"
        struct.pack_into("<H", pe, 68, 0x8664)
        self.assertEqual(self.audit("binary", "win", pe)["source"]["arch"], "x86_64")
        self.assertEqual(
            self.audit("binary", "truncated", b"MZ")["coverage"]["format_analysis"],
            "failed",
        )

    def test_language_and_handler_indicators(self):
        r = self.audit(
            "git",
            "src.tar",
            tar(
                {
                    "main.go": b'package main\nfunc f() {mcp.NewTool("g")}',
                    "lib.rs": b'#[tool(name = "r")] fn f(){}',
                    "app.swift": b'Tool(name: "s")',
                    "server.py": b'@s.tool()\ndef py():\n def nested():\n  return os.getenv("ignored")\n return open("file")',
                }
            ),
        )
        tools = {t["name"]: t for t in r["details"]["toolDeclarations"]}
        expected = {"py"}
        for status in r["details"]["languageParsers"]:
            if status["state"] != "not_run" and status["language"] in {
                "Go",
                "Rust",
                "Swift",
            }:
                expected.add({"Go": "g", "Rust": "r", "Swift": "s"}[status["language"]])
        self.assertEqual(set(tools), expected)
        self.assertEqual(
            tools["py"]["handlerCallIndicators"],
            [{"callee": "open", "line": 5, "operation": "filesystem_read"}],
        )

    def test_pyinstaller_member_index(self):
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        toc = struct.pack(">IIIIBc", 24, 0, 4, 4, 0, b"s") + b"entry\0"
        magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
        cookie = struct.pack(
            ">8sIIII64s", magic, 4 + len(toc) + 88, 4, len(toc), 312, b"libpython"
        )
        r = self.audit("binary", "packed", elf + b"CODE" + toc + cookie)
        listing = r["details"]["binary"]["embeddedArchive"]
        self.assertEqual(listing["state"], "complete")
        self.assertEqual(listing["entries"][0]["name"], "entry")
        self.assertEqual(listing["entries"][0]["offset"], 64)

    def test_python_tool_credential_parameter_defaults(self):
        source = b"""@server.tool()
def query(api_key=None, *, client_secret, page_token=None, access_token=Field(...)):
    pass
server.add_tool(query, name="alias")
"""
        report = self.audit("source", "src.tar", tar({"main.py": source}))
        tools = report["details"]["toolDeclarations"]
        self.assertEqual({tool["name"] for tool in tools}, {"query", "alias"})
        for tool in tools:
            self.assertEqual(tool["credentialLikeParameters"], [
                {"name": "api_key", "argumentRequirement": "optional"},
                {"name": "client_secret", "argumentRequirement": "required"},
                {"name": "access_token", "argumentRequirement": "unconfirmed"},
            ])
        self.assertFalse(report["details"].get("credentialRequirements"))

    def test_nullable_and_pydantic_field_credentials(self):
        source = b"""from pydantic import Field as F
@server.tool()
def search(api_key: str | None, access_token: str | None = None,
           client_secret: str = F(...), password: str | None = F(default=None),
           other_api_key: str = F(default_factory=get_value)):
    pass
"""
        report = self.audit("source", "src.tar", tar({"main.py": source}))
        tool, = report["details"]["toolDeclarations"]
        self.assertEqual({p["name"]: p["argumentRequirement"] for p in tool["credentialLikeParameters"]}, {
            "api_key": "required", "access_token": "optional", "client_secret": "required",
            "password": "optional", "other_api_key": "unconfirmed",
        })

    def test_annotated_field_default_in_tool_schema(self):
        source = b"""from typing import Annotated as A
from pydantic import Field as F
@server.tool()
def query(api_key: A[str | None, F(default=None)], password: A[str, F(...)],
          access_token: A[str, F(description="test")],
          client_secret: A[str, F(default_factory=get_value)],
          old_password: A[str, F(default=None), F(...)],
          auth_token: A[str, F(...)] = None):
    pass
"""
        report = self.audit("source", "src.tar", tar({"main.py": source}))
        tool, = report["details"]["toolDeclarations"]
        self.assertEqual({p["name"]: p["argumentRequirement"] for p in tool["credentialLikeParameters"]}, {
            "api_key": "optional", "password": "required", "access_token": "required",
            "client_secret": "unconfirmed", "old_password": "unconfirmed", "auth_token": "optional",
        })

    def test_low_level_module_schema_binding(self):
        template = """SCHEMA: dict = {"properties": {"apiKey": {}, "pageToken": {}}, "required": ["apiKey"]}
%s
@server.list_tools()
def tools(%s):
    return [Tool(name="lookup", inputSchema=SCHEMA)]
"""
        for extra, parameter, expected in [
            ("", "", [{"name": "apiKey", "argumentRequirement": "required"}]),
            ("SCHEMA['required'].clear()", "", []),
            ("other = SCHEMA", "", []),
            ("SCHEMA = {}", "", []),
            ("", "SCHEMA", []),
            ("from elsewhere import different as SCHEMA", "", []),
        ]:
            with self.subTest(extra=extra, parameter=parameter):
                source = (template % (extra, parameter)).encode()
                report = self.audit("source", "src.tar", tar({"main.py": source}))
                tool, = report["details"]["toolDeclarations"]
                self.assertEqual(tool.get("credentialLikeParameters", []), expected)

    def test_low_level_credential_parameters_follow_literal_schema(self):
        source = b"""@server.list_tools()
def tools():
 return [
    Tool(name="lookup", inputSchema={"properties":{"password":{}, "api_key":{}, "page_token":{}}, "required":["password"]}),
    Tool(name="conditional", inputSchema={"properties":{"api_key":{}}, "anyOf": branches}),
    Tool(name="dynamic", inputSchema={"properties":{"api_key":{}}, "required": names}),
    Tool(name="merged", inputSchema={"properties":{"api_key":{}}, **other}),
 ]
"""
        report = self.audit("source", "src.tar", tar({"main.py": source}))
        tools = {row["name"]: row.get("credentialLikeParameters", []) for row in report["details"]["toolDeclarations"]}
        self.assertEqual(tools["lookup"], [
            {"name": "api_key", "argumentRequirement": "optional"},
            {"name": "password", "argumentRequirement": "required"},
        ])
        for name in ("conditional", "dynamic"):
            self.assertEqual(tools[name], [{"name": "api_key", "argumentRequirement": "unconfirmed"}])
        self.assertEqual(tools["merged"], [])

    def test_credential_parameter_spelling_preserves_public_names(self):
        source = b"""@server.tool()
def search(serviceAPIKey, pageToken=None, clientSecret=None):
    pass
@server.list_tools()
def tools():
    return [Tool(name="lookup", inputSchema={
        "properties": {"apiKey": {}, "API_KEY": {}, "pageToken": {}, "apiKeyHint": {}},
        "required": ["apiKey"],
    })]
"""
        report = self.audit("source", "src.tar", tar({"main.py": source}))
        params = {tool["name"]: {p["name"]: p["argumentRequirement"]
                                 for p in tool.get("credentialLikeParameters", [])}
                  for tool in report["details"]["toolDeclarations"]}
        self.assertEqual(params, {
            "search": {"serviceAPIKey": "required", "clientSecret": "optional"},
            "lookup": {"apiKey": "required", "API_KEY": "optional"},
        })

    def test_python_explicit_and_low_level_registration(self):
        source = b"""def lookup(arg):
 return os.getenv("SET_BY_TEST")
server.add_tool(lookup, name="status")
@server.list_tools()
async def list_tools():
 return [Tool(name="write_note",inputSchema={}),Tool(name="ping",inputSchema={})]
@server.call_tool()
async def call(name,args):
 if name == "write_note":
  return open("note","w")
 elif name == "ping":
  return "ok"
"""
        r = self.audit("source", "src.tar", tar({"main.py": source}))
        tools = {x["name"]: x for x in r["details"]["toolDeclarations"]}
        self.assertEqual(set(tools), {"status", "write_note", "ping"})
        self.assertEqual(
            tools["status"]["handlerCallIndicators"][0]["callee"], "os.getenv"
        )
        self.assertEqual(
            tools["write_note"]["handlerCallIndicators"][0]["callee"], "open"
        )
        self.assertEqual(tools["ping"]["handlerCallIndicators"], [])

    def test_packaged_plaintext_layouts(self):
        elf = bytearray(64)
        elf[:7] = b"\x7fELF\x02\x01\x01"
        js = b's.tool("note",{},async()=>{return "ok";});'
        path = b"/$bunfs/root/main.js"
        base = path + b"\0" + js + b"\0"
        row = struct.pack(
            "<IIIIIIII4B", 0, len(path), len(path) + 1, len(js), 0, 0, 0, 0, 1, 1, 1, 0
        )
        graph = base + row
        bun = (
            elf
            + graph
            + struct.pack("<QIII4x", len(graph), len(base), len(row), 0)
            + b"\n---- Bun! ----\n"
        )
        bun += struct.pack("<Q", len(bun) + 8)
        nexe = (
            elf + js + b"assets" + b"<nexe~~sentinel>" + struct.pack("<dd", len(js), 6)
        )
        payloadpos = 2048
        vfs = json.dumps({"/snapshot/main.js": {"1": [0, len(js)]}})
        prelude = (
            "(function () { return (function () {})(function(exports){\n},\n"
            + vfs
            + '\n,\n"/snapshot/main.js"\n,\n{}\n,\n{}\n,\n0\n);\n})'
        ).encode()
        prefix = bytearray(elf)
        for k, v in {
            "PAYLOAD_POSITION": payloadpos,
            "PAYLOAD_SIZE": len(js),
            "PRELUDE_POSITION": payloadpos + len(js),
            "PRELUDE_SIZE": len(prelude),
        }.items():
            prefix += f"var {k} = {v} | 0;".encode()
        pkg = prefix + bytes(payloadpos - len(prefix)) + js + prelude
        for kind, data in (("Bun", bun), ("pkg", pkg), ("nexe", nexe)):
            with self.subTest(kind=kind):
                r = self.audit("binary", "sample", data)
                record = r["details"]["packedSources"][0]
                self.assertEqual(record["packer"], kind)
                self.assertEqual(record["reason"], "plaintext_ranges_only")
                member = record["members"][0]
                self.assertEqual(
                    data[member["offset"] : member["offset"] + member["size"]], js
                )
                self.assertEqual(r["details"]["toolDeclarations"][0]["name"], "note")
                corrupted = self.audit("binary", "sample", data[:-2])
                self.assertFalse(corrupted["details"].get("toolDeclarations"))

    def test_mcpb_distinguishes_platform_launch_and_claim(self):
        spec = {
            "name": "notes",
            "server": {
                "type": "node",
                "entry_point": "src.js",
                "mcp_config": {
                    "command": "node",
                    "args": ["${__dirname}/src.js"],
                    "platform_overrides": {
                        "win32": {
                            "args": [
                                "${__dirname}/compiled.js",
                                "--token",
                                "TEST_SECRET",
                            ]
                        }
                    },
                },
            },
        }
        data = zip_bytes(
            {
                "manifest.json": json.dumps(spec).encode(),
                "src.js": b"",
                "compiled.js": b"",
            }
        )
        r = self.audit("extension", "notes.mcpb", data)
        self.assertEqual(r["coverage"]["launch_configuration"], "complete")
        self.assertEqual(
            [x["entryMember"] for x in r["details"]["launchConfigurations"]],
            ["src.js", "compiled.js"],
        )
        self.assertTrue(any("differs" in f["title"] for f in r["findings"]))
        self.assertNotIn("TEST_SECRET", json.dumps(r))

    def test_shared_extension_depth_budget(self):
        base = {
            "manifest.json": b'{"name":"owned","server":{"type":"node","entry_point":"main.js"}}',
            "main.js": b"",
        }
        body = zip_bytes(base)
        for level in range(1, 6):
            body = zip_bytes({**base, "child.mcpb": body})
            report = self.audit("extension", "bundle.mcpb", body)
            self.assertEqual(
                report["details"]["extensionBudget"]["nestedContainers"], min(level, 4)
            )
            item = report
            for _ in range(min(level, 4)):
                item = item["details"]["nestedExtensions"][0]
            self.assertEqual(
                item["details"].get("uninspectedContainers", []),
                ["child.mcpb"] if level == 5 else [],
            )

    def test_input_shape_validation_and_archive_budget(self):
        # A generic manifest and a renamed source archive must not pass format validation.
        generic = zip_bytes({"manifest.json": b'{"name":"generic"}'})
        self.assertEqual(
            self.audit("extension", "test.mcpb", generic)["coverage"][
                "format_analysis"
            ],
            "failed",
        )
        self.assertEqual(
            self.audit(
                "pypi", "test.whl", zip_bytes({"pkg/PKG-INFO": b"Name: ordinary"})
            )["coverage"]["format_analysis"],
            "failed",
        )
        from unittest.mock import patch

        zip_fixture_for_budget = zip_bytes({"a": b"1", "b": b"2", "c": b"3"})
        with (
            patch("mcp_radar.artifacts.FILES", 2),
            patch("mcp_radar.artifacts.zipfile.ZipFile") as parse,
        ):
            too_many = self.audit("source", "source.zip", zip_fixture_for_budget)
            parse.assert_not_called()
            self.assertEqual(too_many["coverage"]["format_analysis"], "failed")

    def test_bad_paths(self):
        r = self.audit("source", "bad.tar", tar({"../outside": b"a"}))
        self.assertEqual(r["coverage"]["format_analysis"], "failed")
        self.assertFalse((self.root.parent / "outside").exists())

    def test_pypi_and_source_startup_conditions(self):
        sdist = tar(
            {
                "pkg-1.0/PKG-INFO": b"Name: pkg\nVersion: 1.0\n",
                "pkg-1.0/src/pkg/cli.py": (
                    b'import os, sys, argparse\n'
                    b'def main():\n'
                    b'    key = os.getenv("PYPI_REQUIRED_KEY")\n'
                    b'    if not key:\n'
                    b'        sys.exit(1)\n'
                    b'    p = argparse.ArgumentParser()\n'
                    b'    p.add_argument("--transport", choices=["stdio", "http"])\n'
                    b'    p.parse_args()\n'
                ),
                "pkg-1.0/tests/test_cli.py": b'import os\nos.environ["TEST_ONLY_ENV"]\n',
            }
        )
        rep = self.audit("sdist", "pkg-1.0.tar.gz", sdist)
        self.assertEqual(rep["coverage"]["installation_conditions"], "partial")
        joined = "\n".join(rep.get("conditions", []))
        self.assertIn("PYPI_REQUIRED_KEY", joined)
        self.assertIn("--transport", joined)
        self.assertNotIn("TEST_ONLY_ENV", joined)

        js_src = tar(
            {
                "package.json": b'{"name":"src-app","version":"1.0.0","bin":{"app":"dist/cli.js"}}',
                "dist/cli.js": (
                    b'import { parseArgs } from "node:util";\n'
                    b'const { values } = parseArgs({ options: { "unsafe-disable-auth": { type: "boolean" } } });\n'
                    b'if (!values.unsafeDisableAuth) { app.use("/mcp", auth); }\n'
                ),
            }
        )
        src_rep = self.audit("source", "repo.tar", js_src)
        self.assertEqual(src_rep["coverage"]["installation_conditions"], "partial")
        self.assertTrue(
            any("--unsafe-disable-auth" in c for c in src_rep.get("conditions", []))
        )


if __name__ == "__main__":
    unittest.main()
