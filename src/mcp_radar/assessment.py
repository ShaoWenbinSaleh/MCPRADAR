"""Join redacted configuration claims to explicit scan evidence within one deployment."""

import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .config import bound_grants
from .coverage import check_satisfied
from .report import first_report
from .workspace import now


def _image(value):
    if not isinstance(value, str) or not value:
        return None
    name_tag, _, digest = value.partition("@")
    prefix, _, tail = name_tag.rpartition("/")
    name = "/".join(filter(None, (prefix, tail.partition(":")[0])))
    if "/" not in name:
        name = "registry-1.docker.io/library/" + name
    else:
        registry, rest = name.split("/", 1)
        if registry in ("docker.io", "index.docker.io", "registry-1.docker.io"):
            name = "registry-1.docker.io/" + (
                rest if "/" in rest else "library/" + rest
            )
        elif "." not in registry and ":" not in registry and registry != "localhost":
            name = "registry-1.docker.io/" + name
    return name, digest


def _public_endpoint_match(hint, source):
    try:
        uri = urlsplit(source.get("url", ""))
        if (
            uri.username is not None
            or uri.password is not None
            or uri.scheme not in ("https", "http")
            or not uri.hostname
        ):
            return None
        default = 443 if uri.scheme == "https" else 80
        if (uri.scheme, uri.hostname, uri.port or default) != (
            hint.get("scheme"),
            hint.get("hostname"),
            hint.get("port") or default,
        ):
            return None
        if (
            hint.get("route")
            and not uri.query
            and not uri.fragment
            and hint["route"] == (uri.path or "/")
            and not source.get("queryOmitted", False)
        ):
            return "endpoint_address_match"
        if hint.get("route") and hint["route"] != (uri.path or "/"):
            return None
        return "origin_only"
    except ValueError:
        return None


def _package_relation(hint, scan):
    kind = scan["sourceKind"]
    source = scan["source"]
    name = source.get("name")
    if not isinstance(name, str) or not isinstance(hint.get("name"), str):
        return None
    if kind == "oci":
        configured = _image(hint["name"])
        audited = _image(name)
        if not configured or not audited or configured[0] != audited[0]:
            return None
        expected = configured[1]
        if not expected:
            return "name_only"
        platforms = scan["details"].get("platforms", [])
        if (
            not platforms
            or scan.get("coverage", {}).get("oci_layers") != "complete"
            or scan["coverage"].get("platform_identity") in {"failed", "partial"}
        ):
            return "unverified_image"
        chosen = hint.get("platform")
        if chosen:
            platforms = [
                p
                for p in platforms
                if chosen
                in {
                    f"{p.get('os')}/{p.get('arch')}",
                    f"{p.get('os')}/{p.get('arch')}/{p.get('variant')}",
                }
            ]
            if not platforms:
                return "platform_unobserved"
        if expected == scan.get("immutableRef") or any(
            p.get("digest") == expected for p in platforms
        ):
            return "image_digest_match"
        return "image_digest_mismatch"
    if kind == "pypi":
        normalize = lambda x: re.sub(r"[-_.]+", "-", x).lower()
        same_name = normalize(hint["name"]) == normalize(name)
    else:
        same_name = hint["name"] == name
    if not same_name:
        return None
    if not hint.get("version"):
        return "name_only"
    if not source.get("version"):
        return "version_unobserved"
    if hint["version"] != source["version"]:
        return "release_version_mismatch"
    bound = source.get("registryReleaseVerified") is True
    return "release_identity_match" if bound else "manifest_identity_match"


def _matches(server, scans):
    hint = server.get("sourceHint", {})
    endpoint = server.get("endpointHint", {})
    for scan in scans:
        kind = scan["sourceKind"]
        relation = None
        if hint and hint.get("kind") == kind:
            relation = _package_relation(hint, scan)
        elif endpoint and kind == "endpoint":
            relation = _public_endpoint_match(endpoint, scan["source"])
            if (
                relation == "endpoint_address_match"
                and scan["coverage"].get("initialize") != "complete"
            ):
                relation = "endpoint_unobserved"
            elif relation == "endpoint_address_match" and server.get(
                "credentialHeaderDeclared"
            ):
                relation = "address_match_identity_unknown"
        elif kind == "pypi" and server.get("moduleHint"):
            entrypoints = scan["details"].get("entrypoints", {})
            module = server["moduleHint"]
            if isinstance(entrypoints, dict) and any(
                isinstance(v, str) and v.split(":")[0] == module
                for v in entrypoints.values()
            ):
                relation = "module_metadata_candidate"
        if relation:
            yield {
                "scan": scan["reportId"],
                "relationship": relation,
                "digest": scan["source"].get("sha256"),
                "sourceId": scan.get("sourceId"),
            }


def _live_grants(grants):
    valid = []
    at = datetime.now(timezone.utc)
    for grant in grants:
        try:
            if (
                datetime.fromisoformat(grant["issuedAt"])
                <= at
                < datetime.fromisoformat(grant["expiresAt"])
            ):
                valid.append(grant)
        except (TypeError, ValueError, KeyError):
            continue
    return valid


def _bound_observation(server, scan):
    details = scan["details"]
    binding = server.get("receiptBinding") or {}
    transport = binding.get("transport")
    observed_transport = scan["source"].get("transport")
    return (
        binding.get("kind") == "anonymous_endpoint_v1"
        and details.get("identityScope") == "anonymous"
        and details.get("authorizationHeader") is False
        and (
            transport == "unspecified"
            or {"http": "streamable-http"}.get(transport, transport)
            == observed_transport
        )
    )


def _observation_kind(scan):
    if scan["source"].get("kind") == "runtime":
        return "runtime"
    if scan["sourceKind"] == "endpoint":
        return "endpoint"
    return "artifact"


def _tool_refs(scan):
    refs = {}
    for object_id, rows in scan.get("inventory", {}).items():
        for row in rows:
            if row.get("kind") != "tools":
                continue
            refs.setdefault(row["key"], []).append(
                {
                    "objectId": object_id,
                    "attribution": row.get("attribution"),
                }
            )
    return refs


def _surface_pair(artifact, observation):
    observed_kind = _observation_kind(observation)
    digest = artifact["source"].get("sha256")
    same_digest = (
        observed_kind == "runtime"
        and isinstance(digest, str)
        and bool(re.fullmatch(r"[0-9a-f]{64}", digest))
        and digest == observation["source"].get("sha256")
    )
    binding = "same_artifact_digest" if same_digest else "operator_selected_subject"
    observed_check = "runtime" if observed_kind == "runtime" else "tools/list"
    observed_coverage = observation["coverage"].get(observed_check, "not_run")
    pair = {
        "staticReport": artifact["reportId"],
        "staticRevision": artifact.get("revision", 1),
        "observationReport": observation["reportId"],
        "observationRevision": observation.get("revision", 1),
        "binding": binding,
        "staticCoverage": artifact["coverage"].get("static_source", "not_run"),
        "observedCoverage": observed_coverage,
        "differences": [],
    }
    if same_digest:
        pair["artifactSha256"] = digest
    elif artifact["sourceKind"] == "oci" and observed_kind == "runtime":
        # An exact match identifies bytes from an effective image entrypoint.
        # The standalone VM did not run the image's command, user or mounts.
        guest = observation["source"]
        targets = {
            f"{p['digest']}/{p['entrypoint'].lstrip('/')}": p["digest"]
            for p in artifact["details"].get("platforms", [])
            if p.get("entrypointState") == "present"
            and isinstance(p.get("entrypoint"), str)
            and isinstance(p.get("digest"), str)
            and p.get("os") == guest.get("guestOS")
            and {"amd64": "x86_64", "arm64": "arm64"}.get(p.get("arch"))
            == guest.get("arch")
            and guest.get("arch")
        }
        matches = [
            c
            for c in artifact["details"].get("components", [])
            if c.get("member") in targets
            and c.get("sha256") == guest.get("sha256")
            and re.fullmatch("[0-9a-f]{64}", c.get("sha256") or "")
        ]
        if len(matches) == 1:
            component = matches[0]
            pair.update(
                binding="same_entrypoint_bytes",
                member=component["member"],
                manifestDigest=targets[component["member"]],
                componentSha256=component["sha256"],
                imageExecution="not_observed",
            )
    if (
        observed_kind == "runtime"
        and observation["source"].get("transport") == "runtime"
    ):
        # D3 exercises an operator-defined workflow, which may run outside an
        # MCP handler. Preserve the witnessed fact without inventing a tool ID.
        pair["comparisonKind"] = "owned_workflow"
        pair["operationEvidence"] = [
            {
                "operationId": event.get("operationId"),
                "kind": event.get("kind"),
                "observationPointer": f"/details/events/{index}",
            }
            for index, event in enumerate(observation["details"].get("events", []))
            if isinstance(event, dict)
        ]
        pair["coverage"] = (
            "complete"
            if same_digest
            and observed_coverage == "complete"
            and pair["operationEvidence"]
            else "partial"
            if pair["operationEvidence"]
            else "not_run"
        )
        return pair
    before, after = _tool_refs(artifact), _tool_refs(observation)
    if pair["staticCoverage"] not in (
        "complete",
        "partial",
    ) or observed_coverage not in ("complete", "partial", "not_applicable"):
        pair["coverage"] = "not_run"
        return pair
    observed_complete = check_satisfied(observation, observed_check) and not (
        observed_coverage == "not_applicable" and after
    )
    ambiguous_services = len(set(artifact.get("serviceBindings", {}).values())) > 1
    pair["coverage"] = (
        "complete"
        if same_digest
        and not ambiguous_services
        and pair["staticCoverage"] == "complete"
        and observed_complete
        else "partial"
    )
    for name in sorted(before.keys() | after.keys()):
        static, observed = before.get(name, []), after.get(name, [])
        if (
            len(static) > 1
            or len(observed) > 1
            or ambiguous_services
            or any(row["attribution"] == "ambiguous" for row in static + observed)
        ):
            state = "ambiguous"
            pair["coverage"] = "partial"
        elif static and observed:
            continue
        elif observed:
            state = ("observed_without_static_declaration" if pair["staticCoverage"] == "complete"
                     else "static_inventory_incomplete")
        elif observed_complete:
            state = "declared_without_observed_entry"
        else:
            state = "observation_incomplete"
        # Report references point back to the original member, line or JSON Pointer.
        # Avoid copying arbitrary metadata, endpoint paths or argument values.
        pair["differences"].append(
            {
                "state": state,
                "staticObjects": [row["objectId"] for row in static],
                "observedObjects": [row["objectId"] for row in observed],
            }
        )
    return pair


def _surface_findings(pairs):
    findings = []
    for pair in pairs:
        if pair["binding"] != "same_artifact_digest":
            continue
        for change in pair["differences"]:
            if change["state"] in (
                "declared_without_observed_entry",
                "observed_without_static_declaration",
            ):
                findings.append(
                    {
                        "title": "Review a static declaration and observed tool inventory difference",
                        "severity": "medium"
                        if change["state"] == "declared_without_observed_entry"
                        else "informational",
                        "evidence": {
                            "layer": "runtime_observation",
                            "staticReport": pair["staticReport"],
                            "observationReport": pair["observationReport"],
                            "artifactSha256": pair["artifactSha256"],
                            **change,
                        },
                    }
                )
    return findings


def link_change_grants(comparison, baseline, candidate, config, server_name):
    if config.get("sourceKind") != "config" or baseline["sourceKind"] != "endpoint":
        raise ValueError("Link an endpoint comparison to a saved client configuration")
    servers = [
        s for s in config["details"].get("servers", []) if s["name"] == server_name
    ]
    if len(servers) != 1 or servers[0].get("enabledClaim") is False:
        raise ValueError("Select a single enabled server in the configuration")
    server = servers[0]
    if any(
        _public_endpoint_match(server.get("endpointHint", {}), r["source"])
        != "endpoint_address_match"
        for r in (baseline, candidate)
    ):
        raise ValueError("The configuration must bind the precise observed endpoint")
    cutoff = datetime.fromisoformat(baseline["observedAt"])
    grants = [
        g
        for g in _live_grants(bound_grants(server))
        if datetime.fromisoformat(g["issuedAt"]) <= cutoff
        and all(_bound_observation(server, r) for r in (baseline, candidate))
    ]
    comparison["details"]["deploymentReference"] = {
        "configReport": config["reportId"],
        "configRevision": config["revision"],
        "server": server_name,
    }
    for change in comparison["details"]["changes"]:
        obj = (change["old"] or change["new"])[0]
        if obj["kind"] != "tools":
            continue
        matching = [g for g in grants if g["tool"] == obj["key"]]
        change["priorDeploymentScope"] = {
            "status": "scoped" if matching else "unknown",
            "grants": matching,
        }


def _assess_surfaces(anchor, scans):
    if _observation_kind(anchor) != "artifact" or anchor["sourceKind"] == "config":
        raise ValueError(
            "Supply an artifact inspection followed by endpoint or runner observations"
        )
    if not scans or any(
        scan.get("subjectId") != anchor.get("subjectId")
        or scan.get("sourceKind") == "config"
        for scan in scans
    ):
        raise ValueError(
            "Select observations registered under the same explicit subject as the artifact"
        )
    observations = [s for s in scans if _observation_kind(s) != "artifact"]
    if not observations:
        raise ValueError(
            "A surface assessment requires at least one protocol or runtime observation"
        )
    artifacts = [anchor, *(s for s in scans if _observation_kind(s) == "artifact")]
    if len(artifacts) * len(observations) > 256:
        raise ValueError("Too many explicitly grouped artifact and observation pairs")
    pairs = [
        _surface_pair(artifact, observation)
        for artifact in artifacts
        for observation in observations
    ]
    raw = {
        "source": {"kind": "surface_assessment", "staticReport": anchor["reportId"]},
        "coverage": {
            "surface_correlation": "complete"
            if all(pair["coverage"] == "complete" for pair in pairs)
            else "partial"
        },
        "findings": _surface_findings(pairs),
        "details": {
            "surfaces": pairs,
            "selectedSources": [
                _surface_reference(s) for s in [*artifacts, *observations]
            ],
            "limitations": [
                "A shared subject groups user-selected evidence. An endpoint inventory "
                "does not identify which binary the server or client executed."
            ],
        },
    }
    report = first_report(raw, "config")
    report.update(
        observation="surface_assessment",
        sourceKind=anchor["sourceKind"],
        subjectId=anchor["subjectId"],
    )
    return report


def _surface_reference(scan):
    return {
        "subjectId": scan.get("subjectId"),
        "sourceKind": scan["sourceKind"],
        "transport": scan["source"].get("transport"),
        "reportId": scan["reportId"],
        "revision": scan.get("revision", 1),
        "immutableRef": scan.get("immutableRef"),
        "sha256": scan["source"].get("sha256"),
        "toolObjects": _tool_refs(scan),
    }


def assess(config, scans):
    if config.get("observation") != "first_seen" or any(
        s.get("observation") != "first_seen" for s in scans
    ):
        raise ValueError("Expected scans or observations as evidence")
    inputs = list({s["reportId"]: s for s in scans}.values())
    if len(inputs) > 64:
        raise ValueError("An assessment accepts up to 64 evidence reports")
    if config.get("sourceKind") != "config":
        return _assess_surfaces(config, inputs)
    by_id = {s["reportId"]: s for s in inputs}
    runtimes = [s for s in inputs if _observation_kind(s) == "runtime"]
    links, findings = [], []
    full = {"release_identity_match", "image_digest_match", "endpoint_address_match"}
    mismatches = {"image_digest_mismatch", "release_version_mismatch"}
    for server in config["details"].get("servers", []):
        matches = list(
            _matches(server, (s for s in inputs if _observation_kind(s) != "runtime"))
        )
        strong = [m for m in matches if m["relationship"] in full]
        same_version = [
            m
            for m in matches
            if m["relationship"]
            in {"release_identity_match", "manifest_identity_match"}
        ]
        # Multiple reports of the same content are consistent. Two distinct bytes
        # with a matching package version cannot identify the installed artifact.
        ambiguous = len({m["digest"] for m in same_version if m["digest"]}) > 1
        state = "ambiguous" if ambiguous else "matched" if strong else "unresolved"
        enabled = server.get("enabledClaim") is not False
        if not enabled:
            state = "disabled"
        if enabled and ambiguous:
            findings.append(
                {
                    "title": "Same configured release has differing supplied artifacts",
                    "severity": "medium",
                    "evidence": {
                        "layer": "deployment_claim",
                        "server": server["name"],
                        "configReport": config["reportId"],
                        "candidateScans": [m["scan"] for m in same_version],
                    },
                }
            )
        if enabled and not strong and not same_version:
            for item in matches:
                if item["relationship"] in mismatches:
                    findings.append(
                        {
                            "title": "Configured release differs from supplied evidence",
                            "severity": "medium",
                            "evidence": {
                                "layer": "deployment_claim",
                                "server": server["name"],
                                "configReport": config["reportId"],
                                "artifactReport": item["scan"],
                                "difference": item["relationship"],
                            },
                        }
                    )
        pairs = []
        if state == "matched":
            for match in strong:
                artifact = by_id[match["scan"]]
                if _observation_kind(artifact) != "artifact" or not match["digest"]:
                    continue
                for runtime in runtimes:
                    if runtime.get("subjectId") != artifact.get("subjectId"):
                        continue
                    if runtime["source"].get("sha256") == match["digest"]:
                        pairs.append(_surface_pair(artifact, runtime))
        findings.extend(_surface_findings(pairs))
        verified = _live_grants(bound_grants(server))
        observed = [
            by_id[m["scan"]]
            for m in strong
            if by_id[m["scan"]]["sourceKind"] == "endpoint"
            and _bound_observation(server, by_id[m["scan"]])
        ]
        observed += [
            by_id[p["observationReport"]]
            for p in pairs
            if p["binding"] == "same_artifact_digest"
        ]
        tool_bindings = []
        for g in verified:
            if not isinstance(g.get("tool"), str):
                continue
            refs = [
                {
                    "reportId": o["reportId"],
                    "objectId": r["objectId"],
                    "identityScope": o.get("context", {}).get(
                        "identityScope", "unknown"
                    ),
                }
                for o in observed
                for r in _tool_refs(o).get(g["tool"], [])
                if r["attribution"] != "ambiguous"
            ]
            tool_bindings.append(
                {
                    "receiptSha256": g.get("receiptSha256"),
                    "principal": g.get("principal"),
                    "observerPrincipalBinding": "unknown",
                    "tool": g["tool"],
                    "access": g.get("access"),
                    "scope": g.get("scope"),
                    "confirmationRequired": g.get("confirmationRequired"),
                    "state": {
                        "deny": "observed_and_denied",
                        "confirm": "observed_requires_confirmation",
                    }.get(g.get("access"), "observed_and_granted")
                    if refs
                    else "receipt_only",
                    "observations": refs,
                }
            )
        links.append(
            {
                "server": server["name"],
                "enabledClaim": server.get("enabledClaim"),
                "state": state,
                "matches": matches,
                "surfaces": pairs,
                "claims": server.get("scopeClaims", []),
                "effectiveGrants": verified,
                "toolGrantBindings": tool_bindings,
                "effectiveAuthorization": "scoped" if verified else "unknown",
            }
        )
    applicable = [item for item in links if item["enabledClaim"] is not False]
    current_grants = [grant for link in links for grant in link["effectiveGrants"]]
    for finding in config.get("findings", []):
        if finding.get("evidence") in current_grants:
            findings.append(
                {
                    **finding,
                    "evidence": {
                        **finding["evidence"],
                        "configReport": config["reportId"],
                    },
                }
            )
    raw = {
        "source": {"kind": "deployment", "configReport": config["reportId"]},
        "findings": findings,
        "coverage": {
            "correlation": "complete"
            if config["coverage"].get("config_projection") == "complete"
            and applicable
            and all(i["state"] == "matched" for i in applicable)
            else "partial",
            "effective_authorization": "partial"
            if any(i["effectiveGrants"] for i in links)
            else "not_run",
        },
        "details": {
            "servers": links,
            "inputs": [s["reportId"] for s in inputs],
            "selectedSources": [_surface_reference(s) for s in inputs],
            "limitations": [
                "Configuration, release metadata and addresses describe candidate deployments; actual client execution was not observed."
            ],
        },
    }
    from .config import flow_evidence, grant_conditions

    raw["details"].update(
        flow_evidence(
            {"verifiedGrants": item["effectiveGrants"]} for item in applicable
        )
    )
    raw["conditions"] = grant_conditions(current_grants)
    surfaces = [pair for link in applicable for pair in link["surfaces"]]
    if runtimes:
        raw["coverage"]["runtime_correlation"] = (
            "complete"
            if surfaces
            and all(p["coverage"] == "complete" for p in surfaces)
            and {p["observationReport"] for p in surfaces}
            == {r["reportId"] for r in runtimes}
            else "partial"
        )
    report = first_report(raw, "config")
    report.update(
        observation="deployment_assessment",
        observedAt=now(),
        sourceKind="config",
        subjectId=config["subjectId"],
    )
    return report
