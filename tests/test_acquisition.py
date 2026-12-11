import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from mcp_radar.acquisition import acquire


class AcquireTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / "artifact"

    def test_local_git_snapshot_and_immutable_ref(self):
        repo = self.root / "fixture"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "core.hooksPath=/dev/null",
                    *args,
                ],
                cwd=repo,
                stderr=subprocess.DEVNULL,
            )

        git("init", "-q")
        (repo / "main.py").write_text("print('fixture')")
        (repo / "other.py").symlink_to(repo / "main.py")
        git("add", "main.py", "other.py")
        git("commit", "-qm", "test")
        git("tag", "v1")
        result = acquire("git", str(repo) + "#v1", self.output)
        self.assertEqual(
            result["immutableRef"], git("rev-parse", "HEAD").decode().strip()
        )
        self.assertEqual(result["omittedLinksAndSubmodules"], ["other.py"])
        with tarfile.open(self.output) as archive:
            self.assertEqual(archive.getnames(), ["main.py"])
        again = acquire("git", str(repo) + "#v1", self.output)
        self.assertEqual(result["sha256"], again["sha256"])

    def test_pypi_pin_selection_and_failure_atomicity(self):
        blob = b"example"
        file = {
            "packagetype": "bdist_wheel",
            "filename": "my_pkg-1.0-py3-none-any.whl",
            "url": "https://files.pythonhosted.org/x",
            "digests": {"sha256": hashlib.sha256(blob).hexdigest()},
        }

        def http(url, host, dest, limit):
            value = (
                blob
                if host != "pypi.org"
                else json.dumps(
                    {"info": {"name": "my_pkg", "version": "1.0"}, "urls": [file]}
                ).encode()
            )
            dest.write(value)
            return hashlib.sha256(value).hexdigest()

        with patch("mcp_radar.acquisition._http", side_effect=http):
            report = acquire("pypi", "my_pkg==1.0", self.output)
            self.assertEqual(report["filename"], file["filename"])
            file["digests"]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                acquire("pypi", "my-pkg", self.output)
            self.assertEqual(self.output.read_bytes(), blob)

    def test_oci_pin_and_acquisition(self):
        manifest = b'{"schemaVersion":2}'
        seen = []

        def run(args, **kwargs):
            seen.append(args)
            if args[1] == "inspect":
                return manifest
            Path(args[-1].removeprefix("oci-archive:")).write_bytes(b"fixture")
            return b""

        with (
            patch("mcp_radar.acquisition.shutil.which", return_value="/bin/skopeo"),
            patch("mcp_radar.acquisition._run", side_effect=run),
        ):
            info = acquire("oci", "ghcr.io/org/project:latest", self.output)
        self.assertIn("docker://ghcr.io/org/project@" + info["immutableRef"], seen[-1])
