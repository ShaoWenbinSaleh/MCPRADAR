"""Compare immutable observations under matching context. Absence needs complete coverage."""

import re
import unicodedata
from collections import defaultdict
from urllib.parse import urlsplit, urlunsplit

from .coverage import check_satisfied, required_checks_satisfied
from .workspace import canonical, stable_id

_FIELDS = {
    "tools": ("name", "tools/list"),
    "resources": ("uri", "resources/list"),
    "resourceTemplates": ("uriTemplate", "resources/templates/list"),
    "prompts": ("name", "prompts/list"),
}


def uri_key(value):
    # RFC 6570 expressions contain case-sensitive variable names, including in
    # the authority. Only the literal portions use URI normalization.
    expressions = []
    marker = "mcpradaruritemplate"
    while marker in value.lower():
        marker += "x"

    def preserve(match):
        expressions.append(match.group())
        return marker + str(len(expressions) - 1) + "z"

    protected = re.sub(r"\{[^{}]+\}", preserve, value)

    def percent(m):
        ch = chr(int(m[0][1:], 16))
        return ch if re.fullmatch("[a-zA-Z0-9._~-]", ch) else m[0].upper()

    try:
        u = urlsplit(protected)
        authority = u.netloc
        if u.hostname and "@" not in authority:
            authority = authority.lower()
        path = re.sub(r"%[a-fA-F0-9]{2}", percent, u.path)
        if path.startswith("/"):
            normalized = []
            for part in path.split("/")[1:]:
                if part == "..":
                    if normalized:
                        normalized.pop()
                elif part != ".":
                    normalized.append(part)
            if path.endswith(("/.", "/..")):
                normalized.append("")
            path = "/" + "/".join(normalized)
        normalized_uri = urlunsplit(
            (
                u.scheme.lower(),
                authority,
                path,
                re.sub(r"%[a-fA-F0-9]{2}", percent, u.query),
                re.sub(r"%[a-fA-F0-9]{2}", percent, u.fragment),
            )
        )
        for i, expression in enumerate(expressions):
            normalized_uri = normalized_uri.replace(marker + str(i) + "z", expression)
        return normalized_uri
    except ValueError:
        return value


def object_inventory(report, subject, service_key):
    groups = defaultdict(list)
    details = report["details"]

    def put(group, kind, key, attrs, evidence):
        if not isinstance(key, str):
            return
        identity = uri_key(key) if kind in ("resources", "resourceTemplates") else key
        oid = stable_id("obj/v1", subject, service_key, kind, identity)
        groups[oid].append(
            {
                "objectId": oid,
                "serviceKey": service_key,
                "kind": kind,
                "key": key,
                "check": group,
                "attributes": attrs,
                "evidence": evidence,
            }
        )

    for kind, (key, group) in _FIELDS.items():
        for item in details.get("objects", {}).get(kind, []):
            attrs = {k: v for k, v in item.items() if k not in (key, "evidence")}
            put(group, kind, item.get(key), attrs, item.get("evidence"))
    for item in details.get("toolDeclarations", []):
        if isinstance(item, dict):
            attrs = {
                k: v
                for k, v in item.items()
                if k not in ("name", "evidence", "line", "member", "handlerLine", "nameBinding")
            }
            if "handlerCallIndicators" in attrs:
                attrs["handlerCallIndicators"] = sorted(
                    {
                        canonical([call["callee"], call["operation"]])
                        if call.get("operation")
                        else call["callee"]
                        for call in attrs["handlerCallIndicators"]
                        if isinstance(call, dict) and "callee" in call
                    }
                )
            group = "manifest_tools" if (item.get("evidence") or {}).get("layer") == "declaration" else "static_source"
            attrs.pop("manifestEvidence", None)
            put(group, "tools", item.get("name"), attrs, item.get("evidence"))
    manifest_platforms = {
        p["digest"]: "/".join(
            filter(None, (p.get("os"), p.get("arch"), p.get("variant")))
        )
        for p in details.get("platforms", [])
        if isinstance(p, dict) and p.get("digest")
    }
    for component in details.get("components", []):
        if not isinstance(component, dict) or not isinstance(
            component.get("member"), str
        ):
            continue
        member = component["member"]
        prefix, _, tail = member.partition("/")
        key = (
            manifest_platforms[prefix] + "/" + tail
            if prefix in manifest_platforms
            else member
        )
        put(
            "format_analysis",
            "component",
            key,
            {k: component[k] for k in ("sha256", "format", "arch") if k in component},
            {"member": member},
        )
    binary = details.get("binary", {})
    for part in binary.get("slices", []):
        key = canonical([part.get("arch"), part.get("cpuSubtype")])
        put(
            "format_analysis",
            "architecture",
            key,
            {
                k: part[k]
                for k in (
                    "sha256",
                    "bits",
                    "importedLibraries",
                    "signatureCommandPresent",
                )
                if k in part
            },
            {
                "member": report["source"].get("input"),
                "offset": part.get("offset"),
                "size": part.get("size"),
            },
        )
    for f in report["findings"]:
        evidence = f.get("evidence")
        # Location-only changes (e.g. line number) do not change the capability identity.
        location = (
            evidence.get("member", "")
            if isinstance(evidence, dict)
            else str(evidence or "")
        )
        key = canonical([f.get("title", ""), location, f.get("matchedField", "")])
        attrs = {"severity": f.get("severity")}
        if isinstance(evidence, dict):
            attrs.update(
                {
                    k: evidence[k]
                    for k in (
                        "destinationDigest",
                        "callee",
                        "parameter",
                        "tool",
                        "capability",
                        "verification",
                    )
                    if k in evidence
                }
            )
        put("findings", "finding", key, attrs, evidence)
    return dict(groups)


def _field_reference(row, pointer):
    """For an absent field, cite its closest recorded container."""
    attrs = row["attributes"]
    top, _, tail = pointer[1:].partition("/")
    path = ""
    if top in attrs.get("fieldDigests", {}):
        path = "/" + top
        if (
            top == "inputSchema"
            and tail == "required"
            and "required" in attrs
            or top == "annotations"
            and tail.replace("~1", "/").replace("~0", "~") in attrs.get("hints", {})
        ):
            path = pointer
    if pointer.startswith("/inputSchema/"):
        fields = attrs.get("schemaFieldIndex", {}).get("fields", {})
        nearest = pointer
        while nearest:
            if nearest in fields:
                if len(nearest) > len(path):
                    path = nearest
                break
            nearest = nearest.rpartition("/")[0]
    return {"location": row["evidence"] + path, "fieldPresent": path == pointer}


def _schema_changes(before, after):
    old = before.get("schemaFieldIndex", {})
    new = after.get("schemaFieldIndex", {})
    if old.get("version") != 1 or new.get("version") != 1:
        return set(), "unavailable"
    a, b = old["fields"], new["fields"]
    comparable = set(a) & set(b)
    if old["status"] == "complete":
        comparable.update(b)
    if new["status"] == "complete":
        comparable.update(a)
    state = "complete" if old["status"] == new["status"] == "complete" else "partial"
    return {k for k in comparable if a.get(k) != b.get(k)}, state


def _credential_uses(row):
    facts = set()
    for use in row.get("uses", []):
        attributes = {key: value for key, value in use.items() if key != "evidence"}
        if "whenFalsy" in attributes:
            attributes["whenFalsy"] = sorted(set(attributes["whenFalsy"]))
        facts.add(canonical(attributes))
    return facts


def _installation_changes(left, right):
    """Compare recorded startup facts without treating an unobserved fact as absent."""
    changes = []
    for field, identity in (("credentialRequirements", "variable"), ("environmentSettings", "variable"),
                            ("installationConditions", "condition")):
        old, new = (
            {row[identity]: row for row in report["details"].get(field, [])}
            for report in (left, right)
        )
        for key in sorted(old.keys() | new.keys()):
            before, after = old.get(key), new.get(key)
            if before and after:
                # The same condition may move to another line or archive member.
                if field == "installationConditions":
                    continue
                if field == "environmentSettings":
                    if (before.get("kind"), before.get("flag")) == (after.get("kind"), after.get("flag")):
                        continue
                    state = "modified"
                else:
                    requirements = {before.get("requirement"), after.get("requirement")}
                    if (requirements == {"required"}
                            and set(before.get("anyOf", [])) != set(after.get("anyOf", []))):
                        state = "modified"
                    elif len(requirements) == 1:
                        old_uses, new_uses = _credential_uses(before), _credential_uses(after)
                        if old_uses == new_uses:
                            continue
                        # A missing use alone cannot prove its removal in a partial scan.
                        complete = all(r["coverage"].get("installation_conditions") == "complete"
                                       for r in (left, right))
                        state = "modified" if complete or (old_uses - new_uses and new_uses - old_uses) else "unknown"
                    else:
                        state = "modified" if requirements <= {"optional", "required"} else "unknown"
            else:
                missing = left if before is None else right
                state = ("added" if before is None else "removed") if (
                    missing["coverage"].get("installation_conditions") == "complete"
                ) else "unknown"
            changes.append({"field": field, "key": key, "state": state, "old": before, "new": after})
    return changes


def _grammar_profiles(report):
    profiles = defaultdict(set)
    for row in report["details"].get("languageParsers", []):
        if row.get("parser") != "tree-sitter" or not row.get("language"):
            continue
        if row.get("reason") == "optional grammar unavailable" and row.get("state") == "not_run":
            profile = "unavailable"
        else:
            profile = row.get("grammarDigest") or "unknown"
        profiles[row["language"]].add(profile)
    return profiles


def compare_reports(left, right):
    if (
        left["subjectId"] != right["subjectId"]
        or left["sourceKind"] != right["sourceKind"]
    ):
        raise ValueError("Reports belong to different subjects or input types")
    if left["observation"] != "first_seen" or right["observation"] != "first_seen":
        raise ValueError("Compare two scans or observations, not comparisons")
    differences = []
    if left.get("scannerVersion") != right.get("scannerVersion"):
        differences.append("scannerVersion")
    for field in ("scannerDigest", "inspectorDigest"):
        if field == "inspectorDigest" and field not in left and field not in right:
            continue
        value = left.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value) or value != right.get(field):
            differences.append(field)
    before_grammars, after_grammars = _grammar_profiles(left), _grammar_profiles(right)
    for language in sorted(before_grammars.keys() & after_grammars.keys()):
        before, after = before_grammars[language], after_grammars[language]
        if before != after or len(before) != 1 or "unknown" in before:
            differences.append(f"grammar:{language}")
    if left["sourceKind"] == "endpoint" and (
        left["source"].get("url") != right["source"].get("url")
        or any(r["source"].get("queryOmitted") for r in (left, right))
    ):
        differences.append("endpoint")
    for name in (
        "format",
        "platform",
        "arch",
        "guestOS",
        "protocolVersion",
        "transport",
        "identityScope",
        "profile",
        "mode",
    ):
        if left["context"].get(name) != right["context"].get(name):
            differences.append(name)
    if any(r["source"].get("kind") == "runtime" for r in (left, right)):
        for field in ("guestOS", "arch"):
            if field not in differences and any(
                r["context"].get(field) in (None, "unknown", "null")
                for r in (left, right)
            ):
                differences.append(field)
    changes = []
    if not differences:
        a, b = left["inventory"], right["inventory"]
        # An unattributed declaration can acquire a different object ID once
        # its service is known. Its presence precludes proving a one-sided change.
        def unattributed(inventory):
            return {(row["kind"], row["key"]) for rows in inventory.values() for row in rows
                    if row.get("attribution") == "ambiguous"}

        unresolved_left, unresolved_right = unattributed(a), unattributed(b)
        for oid in sorted(a.keys() | b.keys()):
            old, new = a.get(oid, []), b.get(oid, [])
            if (len(old) > 1 or len(new) > 1
                    or any(row.get("attribution") == "ambiguous" for row in old + new)):
                state = "ambiguous"
            elif not old or not new:
                obj = (old or new)[0]
                missing = right if old else left
                check = obj["check"]
                complete = (required_checks_satisfied(missing) if check == "findings"
                            else check_satisfied(missing, check))
                unresolved = unresolved_right if old else unresolved_left
                if (obj["kind"], obj["key"]) in unresolved:
                    state = "ambiguous"
                else:
                    state = ("removed" if old else "added") if complete else "unknown"
            elif any(
                old[0]["attributes"].get(field)
                and old[0]["attributes"][field] == new[0]["attributes"].get(field)
                for field in ("declarationDigest", "comparisonDigest")
            ):
                continue
            elif old[0]["attributes"] != new[0]["attributes"]:
                state = "modified"
            else:
                continue
            change = {"objectId": oid, "state": state, "old": old, "new": new}
            if state == "modified" and old[0]["kind"] == "tools":
                before, after = old[0]["attributes"], new[0]["attributes"]
                old_args, new_args = (
                    {arg["name"]: arg["argumentRequirement"] for arg in attrs.get("credentialLikeParameters", [])}
                    for attrs in (before, after)
                )
                argument_changes = [
                    {"name": name, "before": old_args.get(name), "after": new_args.get(name)}
                    for name in sorted(old_args.keys() | new_args.keys())
                    if old_args.get(name) != new_args.get(name)
                ]
                if argument_changes:
                    change["credentialLikeParameterChanges"] = argument_changes
                paths = set()
                for field in ("description", "inputSchema", "annotations"):
                    if before.get("fieldDigests", {}).get(field) != after.get(
                        "fieldDigests", {}
                    ).get(field):
                        paths.add("/" + field)
                for hint in set(before.get("hints", {})) | set(after.get("hints", {})):
                    if before.get("hints", {}).get(hint) != after.get("hints", {}).get(
                        hint
                    ):
                        paths.add(
                            "/annotations/" + hint.replace("~", "~0").replace("/", "~1")
                        )
                if before.get("required") != after.get("required"):
                    paths.add("/inputSchema/required")
                if "/inputSchema" in paths:
                    schema_paths, change["schemaFieldComparison"] = _schema_changes(
                        before, after
                    )
                    paths.update(schema_paths)
                if paths:
                    change["changedPointers"] = sorted(paths)
                    change["fieldEvidence"] = [
                        {
                            "pointer": p,
                            "before": _field_reference(old[0], p),
                            "after": _field_reference(new[0], p),
                        }
                        for p in sorted(paths)
                        if isinstance(old[0]["evidence"], str)
                        and isinstance(new[0]["evidence"], str)
                    ]
            review = left.get("review", {})
            if review.get("decision") == "accept" and review.get("objectId") in (
                None,
                oid,
            ):
                change["baselineReview"] = {
                    "reportId": left["reportId"],
                    "revision": left["revision"],
                    "objectId": review.get("objectId"),
                    "decision": "accept",
                    "layer": "local_review",
                }
            changes.append(change)
    # Also compare deployment projections/entrypoint metadata and file-only indicators.
    fields = (
        "servers",
        "scopeClaims",
        "entrypoints",
        "dependencies",
        "components",
        "platforms",
        "architectures",
    )
    metadata = (
        []
        if differences
        else [
            {"field": k, "old": left["details"].get(k), "new": right["details"].get(k)}
            for k in fields
            if left["details"].get(k) != right["details"].get(k)
        ]
    )
    if not differences and left["sourceKind"] in ("npm", "pypi"):
        same_release = (
            left["source"].get("version")
            and left["source"].get("version") == right["source"].get("version")
            and left["source"].get("name") == right["source"].get("name")
        )
        if same_release and left["source"].get("sha256") != right["source"].get(
            "sha256"
        ):
            metadata.append(
                {
                    "field": "releaseArtifactDigest",
                    "old": left["source"].get("sha256"),
                    "new": right["source"].get("sha256"),
                }
            )
    installation = [] if differences else _installation_changes(left, right)
    incomplete = bool(
        differences
        or any(c["state"] in ("unknown", "ambiguous") for c in changes)
        or any(c["state"] == "unknown" for c in installation)
        or any(not required_checks_satisfied(r) for r in (left, right))
    )
    meaningful = any(
        c["state"] in ("added", "removed", "modified") for c in changes
    ) or bool(metadata) or any(c["state"] != "unknown" for c in installation)
    action = (
        "review_upgrade"
        if meaningful
        else "review_current"
        if not differences and right["action"] == "review_current"
        else "insufficient_evidence"
        if incomplete
        else right["action"]
    )
    return {
        "schemaVersion": 1,
        "observation": "comparison",
        "baseline": left["reportId"],
        "candidate": right["reportId"],
        "baselineRevision": left.get("revision", 1),
        "candidateRevision": right.get("revision", 1),
        "source": right["source"],
        "subjectId": right["subjectId"],
        "sourceKind": right["sourceKind"],
        "scope": "Differences between the recorded inputs under the stated observation contexts.",
        "findings": [],
        "coverage": {"comparison": "partial" if incomplete else "complete"},
        "action": action,
        "details": {
            "changes": changes,
            "metadataChanges": metadata,
            "installationChanges": installation,
            "incomparableFields": differences,
            "ruleSetChanged": any(left.get(k) and right.get(k) and left[k] != right[k]
                                  for k in ("scannerVersion", "scannerDigest", "inspectorDigest")),
        },
    }


def name_collisions(inventory):
    by_name = defaultdict(set)
    for entries in inventory.values():
        for entry in entries:
            if entry["kind"] == "tools":
                by_name[unicodedata.normalize("NFC", entry["key"])].add(entry["key"])
    return [sorted(group) for group in by_name.values() if len(group) > 1]
