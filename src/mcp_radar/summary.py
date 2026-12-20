"""Plain-language summary of a report, rendered for a terminal.

The summary is derived from the saved report at output time only: it never changes the
stored JSON, its digests or comparisons. Every statement it makes is a restatement of a
field in the report, so the JSON remains the source of truth for evidence locations.
"""

import re
from collections import Counter

from .coverage import check_satisfied, required_checks

ACTIONS = {
    "review_current": (
        "REVIEW NEEDED",
        "At least one finding needs a human decision before use.",
    ),
    "review_upgrade": (
        "REVIEW CHANGES",
        "The versions differ; review the listed changes before upgrading.",
    ),
    "insufficient_evidence": (
        "INCOMPLETE",
        "Some required checks could not be completed; nothing below is a clean bill of health.",
    ),
    "adjust_configuration": (
        "ADJUST CONFIGURATION",
        "A valid authorization receipt exists; align the configuration with it.",
    ),
    "use_with_conditions": (
        "USE WITH CONDITIONS",
        "No review findings; follow the conditions below when deploying.",
    ),
    "no_issue_found": (
        "NO ISSUE FOUND",
        "All recorded checks completed without conditions or review findings.",
    ),
}
REVIEW_SEVERITIES = ("critical", "high", "medium")
# Static analysis is lexical by design, so these checks are routinely partial.
INHERENTLY_PARTIAL = {"static_source", "installation_conditions", "component_analysis"}
LIMIT = 12


def _subject(report):
    source = report.get("source", {})
    kind = source.get("kind", report.get("sourceKind", "?"))
    if report.get("observation") == "comparison":
        return "comparison", f"{report.get('baseline')} -> {report.get('candidate')}"
    if kind == "deployment":
        return "deployment assessment", source.get("configReport", "?")
    if kind == "surface_assessment":
        return "surface assessment", source.get("staticReport", "?")
    if kind == "url":
        return "remote endpoint", source.get("url", "?")
    if kind == "config":
        client = report.get("details", {}).get("client") or "generic"
        return "client configuration", f"{client} ({_short(source.get('sha256'))})"
    name = source.get("name") or source.get("input") or "?"
    version = source.get("version")
    label = f"{name}@{version}" if version else name
    return kind, label


def _short(digest):
    return f"sha256:{digest[:12]}" if isinstance(digest, str) and digest else "unpinned"


def _tools(report):
    details = report.get("details", {})
    objects = details.get("objects")
    if isinstance(objects, dict):
        return [t.get("name") for t in objects.get("tools", []) if isinstance(t, dict)]
    return [
        t.get("name")
        for t in details.get("toolDeclarations", [])
        if isinstance(t, dict) and t.get("name")
    ]


def _where(row):
    evidence = row.get("evidence") or [{}]
    first = evidence[0] if isinstance(evidence[0], dict) else {}
    member = str(first.get("member", "?")).removeprefix("package/")
    return f"{member}:{first.get('line', '?')}"


def _signals(findings):
    """Group informational source indicators into short capability labels."""
    counts = Counter()
    for f in findings:
        if f.get("severity") not in ("informational", "info", None):
            continue
        title = f.get("title", "")
        if title.startswith("Source indicator: "):
            label = title.removeprefix("Source indicator: ").split(" (")[0]
        elif title.startswith("Source references "):
            label = title.removeprefix("Source references ")
        else:
            label = title
        counts[label] += 1
    return [f"{k} (x{n})" if n > 1 else k for k, n in counts.most_common()]


def _incomplete(report):
    rows = []
    details = report.get("details", {})
    errors = details.get("errors", {}) if isinstance(details.get("errors"), dict) else {}
    for check in sorted(required_checks(report)):
        state = report.get("coverage", {}).get(check)
        if check_satisfied(report, check):
            continue
        note = ""
        if check in errors and isinstance(errors[check], dict):
            err = errors[check]
            note = err.get("reason", "")
            if err.get("httpStatus"):
                note += f" (HTTP {err['httpStatus']})"
        elif state == "not_applicable":
            note = "no reason recorded"
        elif state == "failed" and isinstance(details.get("error"), str):
            note = details["error"]
        elif check in INHERENTLY_PARTIAL and state == "partial":
            note = "expected: static analysis does not prove reachability"
        elif isinstance(details.get("error"), dict) and details["error"].get("stage") == check:
            note = details["error"].get("reason", "")
        rows.append((check, state or "not_run", note))
    # Checks that never ran because an earlier one failed add no information of their own.
    failed = [r for r in rows if r[1] == "failed"]
    skipped = [r for r in rows if r[1] == "not_run" and not r[2]]
    if failed and len(skipped) > 1:
        rows = [r for r in rows if r not in skipped]
        rows.append(
            (f"{len(skipped)} dependent checks", "not_run", "skipped after the failure above")
        )
    return rows


def summarize(report):
    """Structured summary used by the text renderer and by tests."""
    kind, subject = _subject(report)
    verdict, meaning = ACTIONS.get(report.get("action"), (report.get("action", "?"), ""))
    findings = report.get("findings", [])
    details = report.get("details", {})
    creds = {"required": [], "optional": [], "unconfirmed": []}
    groups = set()
    for row in details.get("credentialRequirements", []):
        if isinstance(row, dict) and row.get("requirement") in creds:
            label = row["variable"]
            if row.get("anyOf"):
                group = frozenset(row["anyOf"])
                if group in groups:
                    continue
                groups.add(group)
                label = "(" + " or ".join(row["anyOf"]) + ")"
            creds[row["requirement"]].append(label)
    servers = []
    for s in details.get("servers", []):
        hint = s.get("sourceHint") or {}
        target = hint.get("name") or ""
        if hint.get("kind") == "oci" and target:
            target = f"oci:{target}"
        elif hint.get("kind") and target:
            pin = hint.get("version") or hint.get("tag") or "unpinned"
            target = f"{hint['kind']}:{target}@{pin}"
        servers.append(
            {
                "name": s.get("name") or s.get("server", "?"),
                "launcher": s.get("launcher") or s.get("transport") or s.get("state", "unknown"),
                "target": target,
                "env": s.get("environmentNames", []),
            }
        )
    return {
        "kind": kind,
        "subject": subject,
        "digest": _short(report.get("source", {}).get("sha256")),
        "verdict": verdict,
        "meaning": meaning,
        "tools": _tools(report),
        "servers": servers,
        "credentials": creds,
        "conditions": list(report.get("conditions", [])),
        "switches": [
            f"{row['note']} ({_where(row)})"
            for row in details.get("declaredSwitches", [])
            if isinstance(row, dict) and row.get("note")
        ],
        "delegated": [
            name for name in details.get("delegatedImplementation", []) if isinstance(name, str)
        ],
        "shapeTools": sum(
            1
            for t in details.get("toolDeclarations", [])
            if isinstance(t, dict) and t.get("attribution") == "definition_shape"
        ),
        "review": [
            {"title": f.get("title"), "severity": f.get("severity", "medium")}
            for f in findings
            if f.get("severity", "medium") in REVIEW_SEVERITIES
        ],
        "signals": _signals(findings),
        "incomplete": _incomplete(report),
        "changes": len(details.get("changes", []))
        if report.get("observation") == "comparison"
        else None,
        "metadataChanges": [row["field"] for row in details.get("metadataChanges", [])],
        "installationChanges": [f"{row['key']} ({row['state']})"
                                for row in details.get("installationChanges", [])],
        "incomparableFields": details.get("incomparableFields", []),
        "reportId": report.get("reportId"),
    }


def _section(lines, title, items):
    if not items:
        return
    lines.extend(["", title])
    for item in items[:LIMIT]:
        lines.append(f"  - {item}")
    if len(items) > LIMIT:
        lines.append(f"  ... and {len(items) - LIMIT} more (see the JSON report)")


def text_summary(report):
    s = summarize(report)
    aggregate = s["kind"] in ("comparison", "deployment assessment", "surface assessment")
    lines = [
        f"MCPRADAR  {s['kind']}: {s['subject']}",
        f"Pinned:   {s['digest']}" if not aggregate and s["kind"] != "remote endpoint" else "",
        f"Verdict:  {s['verdict']} - {s['meaning']}",
    ]
    lines = [line for line in lines if line]
    if s["incomparableFields"]:
        _section(lines, "Cannot compare these observations because of:", s["incomparableFields"])
    elif s["changes"] is not None:
        lines.append(f"Changes:  {s['changes']} object comparison entries")
        _section(lines, "Metadata changes:", s["metadataChanges"])
        _section(lines, "Installation changes:", s["installationChanges"])
    if not aggregate and s["kind"] != "client configuration":
        lines.append(f"Tools:    {len(s['tools'])} found" + (
            ": " + ", ".join(s["tools"][:LIMIT]) + (" ..." if len(s["tools"]) > LIMIT else "")
            if s["tools"] else ""
        ))
    if s.get("delegated"):
        lines.append(
            "          (no tool registration traced here; this package imports "
            + ", ".join(s["delegated"])
            + ", which may hold the server implementation: audit it too)"
        )
    _section(lines, "Needs review:", [f"[{r['severity']}] {r['title']}" for r in s["review"]])
    if s["shapeTools"]:
        lines.append(
            f"          ({s['shapeTools']} found as tool definitions whose registration is not traced)"
        )
    _section(lines, "How to run it safely (conditions):", s["conditions"])
    _section(lines, "Declared switches (effect not traced; verify before relying on them):", s["switches"])
    creds = s["credentials"]
    cred_rows = [f"required:    {', '.join(creds['required'])}"] if creds["required"] else []
    if creds["optional"]:
        cred_rows.append(f"optional:    {', '.join(creds['optional'])}")
    if creds["unconfirmed"]:
        cred_rows.append(f"unconfirmed: {', '.join(creds['unconfirmed'])}")
    _section(lines, "Environment variables / credentials:", cred_rows)
    _section(
        lines,
        "Servers in this configuration:",
        [
            f"{v['name']}: {v['launcher']} {v['target']}".rstrip()
            + (f" (env: {', '.join(v['env'])})" if v["env"] else "")
            for v in s["servers"]
        ],
    )
    _section(lines, "Capability signals in the code (informational):", s["signals"])
    _section(
        lines,
        "Not fully checked:",
        [f"{c}: {state}" + (f" - {note}" if note else "") for c, state, note in s["incomplete"]],
    )
    lines.append("")
    lines.append(
        "Evidence locations (files, lines, JSON pointers) are in the JSON report: "
        "rerun with --format json."
    )
    if s["reportId"]:
        lines.append(f"Report ID: {s['reportId']}")
    return "\n".join(_terminal_line(line) for line in lines)


def _terminal_line(line):
    # Keep layout newlines from the renderer. Escape embedded control sequences
    # and bidirectional overrides from names, file paths and package metadata.
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028-\u202e\u2066-\u2069]",
        lambda match: ascii(match[0])[1:-1],
        line,
    )
