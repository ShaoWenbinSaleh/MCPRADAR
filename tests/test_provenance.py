import base64
import hashlib
import json
import unittest
from unittest.mock import patch

from mcp_radar import provenance as p


class ProvenanceTest(unittest.TestCase):
    def test_invalid_bootstrap_version_stops_before_fetch(self):
        with patch.object(p, "_fetch") as fetch:
            for version in (None, True, 0, -1, "1"):
                with (
                    self.subTest(version=version),
                    patch.object(p, "_node", return_value={"version": version}),
                    self.assertRaisesRegex(ValueError, "Missing trusted bootstrap"),
                ):
                    p._capture_tuf()
            fetch.assert_not_called()

    def setUp(self):
        self.artifact = b"archive bytes"
        self.repo = "https://github.com/example/project"
        doc = {
            "_type": "https://in-toto.io/Statement/v1",
            "predicateType": p.SLSA,
            "subject": [
                {
                    "name": "pkg:npm/%40group/pkg@1.0.0",
                    "digest": {"sha512": hashlib.sha512(self.artifact).hexdigest()},
                }
            ],
            "predicate": {
                "buildDefinition": {
                    "externalParameters": {"workflow": {"repository": self.repo}}
                }
            },
        }
        bundle = {
            "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(json.dumps(doc).encode()).decode(),
            }
        }
        bundle["verificationMaterial"] = {
            "tlogEntries": [{"inclusionProof": {"checkpoint": {"envelope": "fixture"}}}]
        }
        self.material = {
            "status": "collected",
            "bundle": bundle,
            "declaredRepository": self.repo,
            "tuf": {"trustedRoot": base64.b64encode(b"test trust material").decode()},
        }

    def verify(self):
        return p.verify(self.material, self.artifact, "@group/pkg", "1.0.0")

    def test_absent_and_unavailable_distinct(self):
        with patch.object(p, "_fetch", side_effect=OSError):
            self.assertEqual(p.capture({"dist": {}})["status"], "absent")
            self.assertEqual(
                p.capture(
                    {
                        "dist": {
                            "attestations": {
                                "url": "https://registry.npmjs.org/attestation"
                            }
                        }
                    }
                )["status"],
                "unavailable",
            )

    def test_subject_does_not_prove_signature(self):
        with patch.object(
            p,
            "_node",
            return_value={"status": "invalid", "reason": "failed verification"},
        ):
            self.assertEqual(self.verify()["status"], "invalid")
        with patch.object(p, "_node", return_value={"status": "unavailable"}):
            self.assertEqual(self.verify()["status"], "unavailable")

    def test_subject_tampering_rejected_before_verifier(self):
        with patch.object(p, "_node", side_effect=AssertionError):
            self.assertEqual(
                p.verify(self.material, b"changed", "@group/pkg", "1.0.0")["status"],
                "invalid",
            )

    def test_repository_binding_and_issuer_policy(self):
        ok = {
            "status": "verified",
            "signer": self.repo + "/.github/workflows/release.yml@v1.0.0",
            "issuer": "https://token.actions.githubusercontent.com",
        }
        with patch.object(p, "_node", return_value=ok):
            self.assertEqual(self.verify()["repositoryMatch"], "match")
            self.material["declaredRepository"] = self.repo + "-mismatch"
            self.assertEqual(self.verify()["repositoryMatch"], "mismatch")
            ok["signer"] = "https://github.com/other/project/.github/workflows/r"
            self.assertEqual(self.verify()["status"], "unavailable")

    def test_imported_unanchored_trust_rejected(self):
        with patch.object(p, "_node", wraps=p._node):
            self.assertEqual(self.verify()["status"], "unavailable")
