import json
from pathlib import Path
import tempfile
import unittest

from mcp_radar.assessment import assess
from mcp_radar.config import audit_config


def scan(report_id, kind, source, *, coverage=None, details=None, immutable=None):
    return {
        "observation": "first_seen",
        "reportId": report_id,
        "sourceKind": kind,
        "sourceId": "source-" + report_id,
        "source": source,
        "immutableRef": immutable,
        "coverage": coverage or {},
        "details": details or {},
    }


class DeploymentAssessment(unittest.TestCase):
    def assess(self, servers, evidence):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "mcp.json"
            path.write_text(json.dumps({"mcpServers": servers}))
            config = audit_config(path)
        config.update(
            sourceKind="config",
            observation="first_seen",
            subjectId="deployment",
            reportId="config",
        )
        result = assess(config, evidence)
        self.assertNotIn("FakeSecret", json.dumps(result))
        return result

    def test_node_pypi_and_ambiguous_release(self):
        servers = {
            "notes": {
                "command": "npx",
                "args": ["notes@1.2.3", "--token", "FakeSecret"],
            },
            "py": {"command": "uvx", "args": ["My_Pkg==2.0"]},
        }
        notes = scan(
            "notes-1",
            "npm",
            {
                "name": "notes",
                "version": "1.2.3",
                "sha256": "a" * 64,
                "registryReleaseVerified": True,
            },
        )
        wheel = scan(
            "my-pkg",
            "pypi",
            {
                "name": "My.Pkg",
                "version": "2.0",
                "sha256": "b" * 64,
                "registryReleaseVerified": True,
            },
        )
        full = self.assess(servers, [notes, wheel])
        self.assertEqual(full["coverage"]["correlation"], "complete")
        for server in full["details"]["servers"]:
            self.assertEqual(
                server["matches"][0]["relationship"], "release_identity_match"
            )
            self.assertEqual(server["effectiveAuthorization"], "unknown")
        another = scan(
            "notes-2", "npm", {"name": "notes", "version": "1.2.3", "sha256": "c" * 64}
        )
        sampled = self.assess(servers, [notes, notes, another, wheel])
        self.assertEqual(sampled["details"]["servers"][0]["state"], "ambiguous")
        self.assertEqual(sampled["coverage"]["correlation"], "partial")
        local = self.assess(servers, [another])
        self.assertEqual(
            local["details"]["servers"][0]["matches"][0]["relationship"],
            "manifest_identity_match",
        )
        self.assertEqual(local["action"], "insufficient_evidence")

    def test_docker_actual_platform_pin_and_aliases(self):
        top, child = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        image = scan(
            "oci",
            "oci",
            {"name": "registry-1.docker.io/library/example"},
            immutable=top,
            coverage={"oci_layers": "complete"},
            details={
                "platforms": [
                    {"digest": child, "os": "linux", "arch": "arm64", "variant": "v8"}
                ]
            },
        )

        def run(ref, platform):
            return self.assess(
                {
                    "image": {
                        "command": "docker",
                        "args": [
                            "run",
                            "--platform",
                            platform,
                            "-e",
                            "A=FakeSecret",
                            ref,
                        ],
                    }
                },
                [image],
            )["details"]["servers"][0]

        self.assertEqual(run("example@" + top, "linux/arm64")["state"], "matched")
        self.assertEqual(
            run("docker.io/example@" + child, "linux/arm64/v8")["state"], "matched"
        )
        self.assertEqual(
            run("docker.io/example@" + child, "linux/amd64")["matches"][0][
                "relationship"
            ],
            "platform_unobserved",
        )
        self.assertEqual(
            run("example:latest", "linux/arm64")["matches"][0]["relationship"],
            "name_only",
        )
        self.assertEqual(
            run("example@sha256:" + "3" * 64, "linux/arm64")["matches"][0][
                "relationship"
            ],
            "image_digest_mismatch",
        )
        self.assertEqual(run("other@" + top, "linux/arm64")["matches"], [])

    def test_url_routes_protected_paths_denied_sessions_and_modules(self):
        remote = scan(
            "remote",
            "endpoint",
            {"url": "https://server.example/mcp"},
            coverage={"initialize": "complete"},
        )
        denied = scan(
            "denied",
            "endpoint",
            {"url": "https://denied.example/mcp"},
            coverage={"initialize": "failed"},
        )
        python = scan(
            "wheel",
            "pypi",
            {"name": "pkg", "version": "1.0"},
            details={"entrypoints": {"demo": "notes.server:main"}},
        )
        servers = {
            "root": {"url": "https://server.example:443/mcp"},
            "other": {"url": "https://server.example/sse"},
            "secret": {
                "url": "https://server.example/private/FakeSecret?token=FakeSecret"
            },
            "auth": {
                "url": "https://server.example/mcp",
                "headers": {"Authorization": "FakeSecret"},
            },
            "denied": {"url": "https://denied.example/mcp"},
            "python": {
                "command": "python",
                "args": ["-m", "notes.server", "FakeSecret"],
            },
        }
        result = self.assess(servers, [remote, denied, python])
        links = {s["server"]: s for s in result["details"]["servers"]}
        self.assertEqual(
            links["root"]["matches"][0]["relationship"], "endpoint_address_match"
        )
        self.assertEqual(links["other"]["matches"], [])
        for name, relation in [
            ("secret", "origin_only"),
            ("denied", "endpoint_unobserved"),
            ("auth", "address_match_identity_unknown"),
            ("python", "module_metadata_candidate"),
        ]:
            self.assertEqual(links[name]["matches"][0]["relationship"], relation)
            self.assertEqual(links[name]["state"], "unresolved")
        self.assertEqual(result["coverage"]["correlation"], "partial")

    def test_cross_source_and_config_scoped_runtime_inventory(self):
        digest = "e" * 64
        static = scan(
            "release",
            "npm",
            {
                "name": "notes",
                "version": "1.2.3",
                "sha256": digest,
                "registryReleaseVerified": True,
            },
            coverage={"static_source": "partial"},
        )
        observed = scan(
            "runner",
            "npm",
            {"kind": "runtime", "transport": "stdio", "sha256": digest},
            coverage={"runtime": "complete"},
        )
        static.update(
            subjectId="notes",
            inventory={
                "a": [{"kind": "tools", "key": "read"}],
                "b": [{"kind": "tools", "key": "declared_note"}],
            },
        )
        observed.update(
            subjectId="notes",
            inventory={
                "a": [{"kind": "tools", "key": "read"}],
                "c": [{"kind": "tools", "key": "additional_note"}],
            },
        )
        cfg = {"notes": {"command": "npx", "args": ["notes@1.2.3"]}}
        result = self.assess(cfg, [observed, static])
        self.assertEqual(result["action"], "review_current")
        pair = result["details"]["servers"][0]["surfaces"][0]
        self.assertEqual(pair["binding"], "same_artifact_digest")
        states = {row["state"]: row for row in pair["differences"]}
        self.assertEqual(
            states["static_inventory_incomplete"]["observedObjects"], ["c"]
        )
        self.assertEqual(
            states["declared_without_observed_entry"]["staticObjects"], ["b"]
        )
        self.assertEqual(result["coverage"]["runtime_correlation"], "partial")
        self.assertEqual(assess(static, [observed])["details"]["surfaces"][0], pair)
        observed["coverage"]["runtime"] = "partial"
        degraded = assess(static, [observed])["details"]["surfaces"][0]
        self.assertIn(
            "observation_incomplete", [c["state"] for c in degraded["differences"]]
        )
        partial = assess(static, [observed])
        self.assertEqual(partial["findings"], [])
        observed["coverage"]["runtime"] = "complete"
        static["coverage"]["static_source"] = "complete"
        complete = assess(static, [observed])
        self.assertIn("observed_without_static_declaration", {
            d["state"] for d in complete["details"]["surfaces"][0]["differences"]
        })
        observed["coverage"]["runtime"] = "not_applicable"
        observed["inventory"] = {}
        unexplained = assess(static, [observed])
        self.assertEqual(unexplained["findings"], [])
        self.assertEqual(unexplained["details"]["surfaces"][0]["coverage"], "partial")
        observed["details"]["notApplicableReasons"] = {"runtime": "No tool capability advertised"}
        explained = assess(static, [observed])
        self.assertEqual(explained["details"]["surfaces"][0]["coverage"], "complete")
        observed["source"]["sha256"] = "f" * 64
        self.assertEqual(
            self.assess(cfg, [observed, static])["details"]["servers"][0]["surfaces"],
            [],
        )
        grouped = assess(static, [observed])
        self.assertEqual(
            grouped["details"]["surfaces"][0]["binding"], "operator_selected_subject"
        )
        self.assertEqual(grouped["findings"], [])
        observed["subjectId"] = "other"
        with self.assertRaises(ValueError):
            assess(static, [observed])

    def test_signed_grant_findings_rechecked_on_assessment(self):
        from datetime import datetime, timedelta, timezone

        release = scan(
            "ep",
            "endpoint",
            {"url": "https://notes.invalid/mcp"},
            coverage={"initialize": "complete"},
            details={"identityScope": "anonymous", "authorizationHeader": False},
        )
        binding = {"kind": "anonymous_endpoint_v1", "transport": "unspecified"}
        server = {
            "name": "notes",
            "endpointHint": {
                "scheme": "https",
                "hostname": "notes.invalid",
                "route": "/mcp",
            },
            "receiptBinding": binding,
        }
        receipt = {
            "layer": "deployment_authorization",
            "server": "notes",
            "receiptSha256": "d" * 64,
            "deploymentBinding": binding,
            "issuedAt": (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat(),
            "access": "write",
            "scope": "*",
            "expiresAt": (
                datetime.now(timezone.utc) + timedelta(minutes=30)
            ).isoformat(),
        }
        server["verifiedGrants"] = [receipt]
        c = scan(
            "c",
            "config",
            {},
            coverage={"config_projection": "complete"},
            details={"servers": [server]},
        )
        c["subjectId"] = "deployment"
        c["findings"] = [
            {"title": "Verified broad grant", "severity": "medium", "evidence": receipt}
        ]
        result = assess(c, [release])
        self.assertEqual(result["action"], "adjust_configuration")
        from copy import deepcopy
        from mcp_radar.config import refresh_config_receipts
        from mcp_radar.assessment import link_change_grants

        legacy = deepcopy(c)
        del legacy["details"]["servers"][0]["receiptBinding"]
        del legacy["details"]["servers"][0]["verifiedGrants"][0]["deploymentBinding"]
        obsolete = assess(legacy, [release])
        self.assertFalse(obsolete["details"]["servers"][0]["effectiveGrants"])
        self.assertFalse(obsolete["findings"])
        self.assertEqual(
            obsolete["details"]["servers"][0]["effectiveAuthorization"], "unknown"
        )
        refreshed = refresh_config_receipts(legacy)
        self.assertEqual(refreshed["coverage"]["effective_authorization"], "not_run")
        self.assertEqual(refreshed["details"]["unboundReceiptServers"], ["notes"])
        self.assertEqual(refreshed["details"]["effectiveAuthorization"], "unknown")

        release.update(observedAt=datetime.now(timezone.utc).isoformat())
        c.update(revision=1)
        receipt.update(tool="vm_echo")
        change = {"old": [{"kind": "tools", "key": "vm_echo"}], "new": []}
        comparison = {"details": {"changes": [change]}}
        link_change_grants(comparison, release, release, c, "notes")
        self.assertEqual(change["priorDeploymentScope"]["status"], "scoped")
        release["details"].update(
            identityScope="another-identity", authorizationHeader=True
        )
        link_change_grants(comparison, release, release, c, "notes")
        self.assertEqual(change["priorDeploymentScope"]["status"], "unknown")
        receipt["expiresAt"] = (
            datetime.now(timezone.utc) - timedelta(minutes=5)
        ).isoformat()
        expired = assess(c, [release])
        self.assertEqual(
            expired["details"]["servers"][0]["effectiveAuthorization"], "unknown"
        )
        self.assertFalse(expired["findings"])
