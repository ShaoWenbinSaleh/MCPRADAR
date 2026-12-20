"""Opt-in full-chain acceptance using real saved VM observations of the same owned release."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from test_plan_acceptance import live_surface, retain

from mcp_radar.workspace import Workspace

FIXTURE = Path(__file__).parent / "fixtures" / "linux-vm-notes"
SOURCE = Path(__file__).resolve().parents[1] / "src"


def tar_payload(members):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        for name, body in members.items():
            item = tarfile.TarInfo(name)
            item.size = len(body)
            item.mode = 0o755 if name == "app/notes" else 0o644
            tar.addfile(item, io.BytesIO(body))
    return output.getvalue()


def oci_release(path, elf):
    members = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}'}

    def blob(mime, value):
        digest = hashlib.sha256(value).hexdigest()
        members["blobs/sha256/" + digest] = value
        return {"mediaType": mime, "size": len(value), "digest": "sha256:" + digest}

    layer = blob(
        "application/vnd.oci.image.layer.v1.tar",
        tar_payload(
            {
                "app/notes": elf.read_bytes(),
                "app/server.js": (FIXTURE / "server.js").read_bytes(),
                "app/package.json": (FIXTURE / "package.json").read_bytes(),
            }
        ),
    )
    config = blob(
        "application/vnd.oci.image.config.v1+json",
        json.dumps(
            {
                "architecture": "arm64",
                "os": "linux",
                "config": {"Entrypoint": ["/app/notes"], "User": "65534"},
                "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
            }
        ).encode(),
    )
    manifest = blob(
        "application/vnd.oci.image.manifest.v1+json",
        json.dumps({"schemaVersion": 2, "config": config, "layers": [layer]}).encode(),
    )
    members["index.json"] = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {**manifest, "platform": {"os": "linux", "architecture": "arm64"}}
            ],
        }
    ).encode()
    path.write_bytes(tar_payload(members))
    return manifest["digest"]


@contextmanager
def node_dispatch():
    # This harness starts only this repository's versioned synthetic reference endpoint.
    script = """import {dispatch} from './server.js';
import {createInterface} from 'node:readline';
for await (const s of createInterface({input:process.stdin})) console.log(JSON.stringify(dispatch(JSON.parse(s))));"""
    with subprocess.Popen(
        ["node", "--input-type=module", "-e", script],
        cwd=FIXTURE,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as node:

        def dispatch(rpc):
            node.stdin.write(json.dumps(rpc) + "\n")
            node.stdin.flush()
            return json.loads(node.stdout.readline())

        try:
            yield dispatch
        finally:
            node.stdin.close()
            node.wait(timeout=4)


@unittest.skipUnless(
    os.environ.get("MCP_RADAR_COMBINATION_WS"),
    "requires real VM workspace with this fixture",
)
class CombinedAudit(unittest.TestCase):
    def test_same_release_all_channels(self):
        workspace = os.environ["MCP_RADAR_COMBINATION_WS"]
        elf = Path(os.environ["MCP_RADAR_COMBINATION_ELF"])
        ws = Workspace(workspace)
        try:
            npm_vm = ws.report(os.environ["MCP_RADAR_COMBINATION_STDIO"])
            elf_vm = ws.report(os.environ["MCP_RADAR_COMBINATION_NATIVE_STDIO"])
            workflow = ws.report(os.environ["MCP_RADAR_COMBINATION_RUNTIME"])
        finally:
            ws.db.close()
        for report in (npm_vm, elf_vm):
            self.assertTrue(report["details"]["destroyed"])
            self.assertEqual(report["source"]["transport"], "stdio")
            self.assertEqual(report["coverage"]["runtime"], "complete")
        subject = npm_vm["subjectId"]

        def cli(*args):
            proc = subprocess.run(
                [sys.executable, "-m", "mcp_radar", "-w", workspace, *map(str, args)],
                check=False,
                env={**os.environ, "PYTHONPATH": str(SOURCE)},
                capture_output=True,
                text=True,
                timeout=90,
            )
            self.assertIn(proc.returncode, (0, 3), proc.stderr)
            return json.loads(proc.stdout)

        def ingest(kind, path):
            return cli("ingest", kind, path, "--subject", subject)["sourceId"]

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            repo = work / "repo"
            repo.mkdir()
            for name in ("package.json", "server.js", "main.go"):
                shutil.copyfile(FIXTURE / name, repo / name)
            git_env = {
                **os.environ,
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
                "GIT_AUTHOR_DATE": "2025-01-01T00:00:00Z",
                "GIT_COMMITTER_DATE": "2025-01-01T00:00:00Z",
            }
            for argv in (
                ["init", "-q"],
                ["add", "."],
                ["commit", "-qm", "Owned fixture"],
            ):
                subprocess.run(["git", "-C", str(repo), *argv], env=git_env, check=True)
            subprocess.run(
                [sys.executable, str(FIXTURE / "build.py"), str(work / "notes.tgz")],
                check=True,
            )
            manifest = oci_release(work / "image.tar", elf)
            scans = [
                cli("inspect", ingest(k, p))
                for k, p in [
                    ("git", repo),
                    ("npm", work / "notes.tgz"),
                    ("oci", work / "image.tar"),
                ]
            ]
            self.assertEqual(npm_vm["source"]["sha256"], scans[1]["source"]["sha256"])
            self.assertIn(
                elf_vm["source"]["sha256"],
                {c["sha256"] for c in scans[2]["details"]["components"]},
            )
            native = cli("inspect", ingest("binary", elf))
            behavior = cli("assess", native["reportId"], workflow["reportId"])
            operation = behavior["details"]["surfaces"][0]
            self.assertEqual(
                (operation["binding"], operation["coverage"]),
                ("same_artifact_digest", "complete"),
            )
            self.assertTrue(
                {"file_read", "connection_accepted"}
                <= {row["kind"] for row in operation["operationEvidence"]}
            )
            self.assertFalse(behavior["findings"])
            with node_dispatch() as dispatch, live_surface(dispatch) as (origin, state):
                observations = [
                    cli(
                        "observe",
                        ingest("endpoint", origin + path),
                        "--transport",
                        transport,
                    )
                    for path, transport in [
                        ("/mcp", "streamable-http"),
                        ("/sse", "sse"),
                    ]
                ]
                self.assertNotIn("tools/call", state["methods"])
                # The operator-supplied client projection is separate from static/VM evidence.
                config = work / "mcp.json"
                config.write_text(
                    json.dumps(
                        {
                            "mcpServers": {
                                "package": {
                                    "command": "npx",
                                    "args": ["mcp-radar-owned-notes@1.0.0"],
                                },
                                "remote": {"url": origin + "/mcp"},
                            }
                        }
                    )
                )
                cfg = cli("inspect", ingest("config", config))
                deployment = cli(
                    "assess",
                    cfg["reportId"],
                    *[r["reportId"] for r in scans + observations + [npm_vm, elf_vm]],
                )
                surfaces = cli(
                    "assess",
                    scans[0]["reportId"],
                    *[
                        r["reportId"]
                        for r in scans[1:] + observations + [npm_vm, elf_vm]
                    ],
                )
            for scan in scans + observations + [npm_vm, elf_vm]:
                self.assertIn(
                    "vm_echo",
                    {
                        row["key"]
                        for rows in scan["inventory"].values()
                        for row in rows
                        if row["kind"] == "tools"
                    },
                )
            pairs = surfaces["details"]["surfaces"]
            self.assertEqual(len(pairs), 12)
            matched = [p for p in pairs if p["binding"] == "same_entrypoint_bytes"]
            self.assertEqual(len(matched), 1)
            self.assertEqual(matched[0]["manifestDigest"], manifest)
            self.assertEqual(matched[0]["imageExecution"], "not_observed")
            self.assertEqual(
                [s["effectiveAuthorization"] for s in deployment["details"]["servers"]],
                ["unknown", "unknown"],
            )
            retain(
                "combined-release.json",
                {
                    "fixture": "mcp-radar-owned-notes@1.0.0",
                    "gitCommit": scans[0]["immutableRef"],
                    "ociManifest": manifest,
                    "npmSha256": scans[1]["source"]["sha256"],
                    "ociEntrypointSha256": elf_vm["source"]["sha256"],
                    "sourceScans": scans,
                    "remoteObservations": observations,
                    "stdioObservations": [npm_vm, elf_vm],
                    "deploymentAssessment": deployment,
                    "surfaceAssessment": surfaces,
                    "workflowAssessment": behavior,
                },
            )
