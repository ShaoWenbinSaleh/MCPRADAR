import hashlib
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from mcp_radar.oci_registry import (
    Registry,
    _permitted_blob_redirect,
    _public_challenge,
    fetch_oci,
    normalize_reference,
)


class OCIRegistryTests(unittest.TestCase):
    def test_docker_hub_short_references(self):
        cases = {
            "mcp/fetch:latest": "docker.io/mcp/fetch:latest",
            "node:20": "docker.io/library/node:20",
            "docker.io/node": "docker.io/library/node",
            "docker.io/mcp/fetch": "docker.io/mcp/fetch",
            "ghcr.io/team/project:1": "ghcr.io/team/project:1",
            "localhost:5000/team/project": "localhost:5000/team/project",
            "localhost/project": "localhost/project",
        }
        for ref, expected in cases.items():
            self.assertEqual(normalize_reference(ref), expected, ref)

    def test_auth_realm_and_blob_redirect_boundaries(self):
        challenge = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="other:repo:push"'
        url = _public_challenge(challenge, "registry-1.docker.io", "library/example")
        self.assertIn("library%2Fexample%3Apull", url)
        self.assertNotIn("push", url)
        with self.assertRaises(ValueError):
            _public_challenge(challenge, "fake.invalid", "library/example")
        self.assertFalse(
            _permitted_blob_redirect(
                "registry-1.docker.io", urlsplit("https://attacker.invalid/x")
            )
        )
        self.assertTrue(
            _permitted_blob_redirect(
                "ghcr.io", urlsplit("https://pkg-containers.githubusercontent.com/x")
            )
        )

    def test_verified_graph_selection_and_tamper(self):
        objects = {}

        def desc(data, media="application/vnd.oci.image.manifest.v1+json"):
            if not isinstance(data, bytes):
                data = json.dumps(data).encode()
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            objects[digest] = data
            return {"size": len(data), "digest": digest, "mediaType": media}

        blob = desc(b"payload", "application/vnd.oci.image.layer.v1.tar")
        configs = [
            desc({"architecture": arch}, "application/vnd.oci.image.config.v1+json")
            for arch in ("arm64", "amd64")
        ]
        manifests = [desc({"config": c, "layers": [blob]}) for c in configs]
        for arch, m in zip(("arm64", "amd64"), manifests):
            m["platform"] = {"os": "linux", "architecture": arch}
        root = desc({"manifests": manifests})

        def fetch(self, route, ref, dest, limit):
            payload = objects[root["digest"] if ref == "latest" else ref]
            dest.write(payload)
            return "sha256:" + hashlib.sha256(payload).hexdigest(), len(payload)

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(Registry, "fetch", fetch),
        ):
            temp = Path(directory)
            result = fetch_oci(
                "ghcr.io/team/project:latest#platform=linux/arm64",
                temp / "out.tar",
                temp,
                1 << 20,
            )
            self.assertEqual(result["selectedManifests"], [manifests[0]["digest"]])
            self.assertEqual(result["excludedDescriptors"], 1)
            with tarfile.open(temp / "out.tar") as pack:
                self.assertIn("blobs/sha256/" + blob["digest"][7:], pack.getnames())
            objects[blob["digest"]] = b"changed"
            with self.assertRaisesRegex(ValueError, "size or digest"):
                fetch_oci("ghcr.io/team/project", temp / "out.tar", temp, 1 << 20)
