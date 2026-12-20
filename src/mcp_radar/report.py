"""Shared first-observation report and offline rendering."""

import base64
import hashlib
import json
from datetime import UTC, datetime
from html import escape

from . import __version__
from .build_identity import scanner_digest
from .coverage import required_checks_satisfied
from .names import add_name_signals

_REQUIRED_CHECKS = {
    "url": (
        "initialize",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    ),
    "npm": ("acquisition", "package_integrity", "archive", "manifest", "static_source"),
    "source": ("input", "format_analysis", "static_source"),
    "pypi": ("input", "format_analysis", "static_source"),
    "oci": ("input", "format_analysis", "oci_layers"),
    "extension": ("input", "format_analysis"),
    "binary": ("input", "format_analysis", "binary_capabilities"),
    "config": ("config_projection",),
    "runtime": ("runtime",),
}


def first_report(result: dict, kind: str) -> dict:
    result = add_name_signals(result)
    coverage = dict(result["coverage"])
    result["coverage"] = coverage
    source = result["source"]
    required_base = list(_REQUIRED_CHECKS.get(source.get("kind"), ()))
    if source.get("format") == "wheel":
        required_base.append("record_integrity")
    if source.get("kind") == "extension":
        required_base.append(
            "asar_index" if source.get("format") == "ASAR" else "entrypoint"
        )
    for check in required_base:
        coverage.setdefault(check, "not_run")
    # A finding may justify review even when another check was incomplete.
    optional = {"runtime", "provenance", "effective_authorization"}
    required = (set(coverage) - optional) | set(required_base)
    if not required:
        required = set(coverage)
    incomplete = not required_checks_satisfied(result, required)
    findings = result["findings"]

    def active_grant(f):
        e = f.get("evidence")
        if not isinstance(e, dict) or e.get("layer") != "deployment_authorization":
            return False
        try:
            expires = datetime.fromisoformat(e["expiresAt"])
            return expires.tzinfo is not None and expires > datetime.now(UTC)
        except (KeyError, TypeError, ValueError):
            return False

    conditions = list(result.get("conditions", []))
    if source.get("kind") == "config":
        for server in result["details"].get("servers", []):
            hint = server.get("sourceHint", {})
            if hint.get("kind") == "npm" and hint.get("tag") == "latest":
                conditions.append(f"Pin and audit an exact version of {hint['name']} before installation.")
    if kind == "url":
        conditions.append(
            "Conclusion applies only to the observed protocol surface and identity."
        )
    if any(f.get("severity") == "low" for f in findings):
        conditions.append(
            "Check the listed low-severity signals in the intended deployment."
        )
    if any(
        f.get("severity") in {"high", "critical"}
        or f.get("severity", "medium") == "medium"
        and not active_grant(f)
        for f in findings
    ):
        action = "review_current"
    elif incomplete:
        action = "insufficient_evidence"
    elif any(active_grant(f) for f in findings):
        action = "adjust_configuration"
    elif conditions:
        action = "use_with_conditions"
    else:
        action = "no_issue_found"
    scope = (
        "Metadata exposed to the observed client. Tool execution, effective permissions "
        "and server implementation are outside this observation."
        if kind == "url"
        else "Static evidence in this npm distribution. Installation, runtime behavior, "
        "effective permissions and transitive dependency behavior were not observed."
        if kind == "npm"
        else "Evidence for this input and the checks listed in coverage. Treat unobserved permissions and behavior as unknown."
    )
    return {
        "schemaVersion": 1,
        "scannerVersion": __version__,
        "observedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "observation": "first_seen",
        "baseline": None,
        "scope": scope,
        "requiredChecks": sorted(required),
        **result,
        "scannerDigest": scanner_digest(),
        "conditions": conditions,
        "action": action,
    }


def json_text(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False)


def _installation_table(report):
    changes = report.get("details", {}).get("installationChanges", [])
    if report.get("observation") != "comparison" or not changes:
        return ""

    def cell(row):
        if row is None:
            return "<td>No recorded evidence</td>"
        value = row.get("requirement") or row.get("kind") or row.get("condition", "")
        if row.get("flag"):
            value += " " + row["flag"]
        uses = []
        if row.get("anyOf"):
            uses.append("One of " + ", ".join(row["anyOf"]))
        for use in row.get("uses", []):
            kind = use.get("kind")
            if kind == "conditional_resolver" and use.get("method") and use.get("whenFalsy"):
                alternatives = ", ".join(sorted(set(use["whenFalsy"])))
                uses.append(f"{use['method']} requires this value when all of these are unset or false: {alternatives}")
            elif kind == "cli_alternative" and use.get("flag"):
                uses.append(f"Alternative command-line option: {use['flag']}")
            elif kind == "settings_field" and use.get("model") and use.get("field"):
                uses.append(f"Settings field: {use['model']}.{use['field']}")
            elif kind == "tool_request_header" and use.get("handler") and use.get("header"):
                uses.append(f"{use['handler']} uses this value in the {use['header']} request header")
        locations = []
        for loc in row.get("evidence", []):
            if isinstance(loc, dict) and loc.get("member"):
                parts = (loc["member"], loc.get("line"), loc.get("column"))
                locations.append(":".join(str(p) for p in parts if p is not None))
        return "<td>" + "<br>".join(escape(v) for v in [value, *uses, *locations]) + "</td>"

    rows = []
    for change in changes:
        rows.append("<tr><th scope='row'>" + escape(change["key"]) + "</th><td>"
                    + escape(change["state"]) + "</td>" + cell(change["old"])
                    + cell(change["new"]) + "</tr>")
    return ("<section><h2>Installation changes</h2><table><thead><tr>"
            "<th>Setting or condition</th><th>Change</th><th>Baseline</th><th>Candidate</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></section>")


def _tool_parameter_table(report):
    if report.get("observation") != "comparison":
        return ""
    rows = []
    for change in report.get("details", {}).get("changes", []):
        parameters = change.get("credentialLikeParameterChanges", [])
        if not parameters:
            continue
        declarations = change.get("new") or change.get("old") or []
        tool = declarations[0]["key"] if declarations else change["objectId"]
        for parameter in parameters:
            before = parameter.get("before") or "Not recorded"
            after = parameter.get("after") or "Not recorded"
            rows.append(f"<tr><td>{escape(tool)}</td><th scope='row'>{escape(parameter['name'])}</th>"
                        f"<td>{escape(before)}</td><td>{escape(after)}</td></tr>")
    if not rows:
        return ""
    return ("<section><h2>Credential-like tool parameter changes</h2><table><thead><tr>"
            "<th>Tool</th><th>Parameter</th><th>Baseline</th><th>Candidate</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></section>")


def html_text(report: dict) -> str:
    css = (
        "body{font:16px system-ui,sans-serif;max-width:72rem;margin:2rem auto;"
        "padding:0 1rem;color:#172126}pre{white-space:pre-wrap;overflow-wrap:anywhere;"
        "padding:1rem;background:#f1f4f5}h2{margin-top:2rem}"
        "table{border-collapse:collapse;width:100%;overflow-wrap:anywhere}"
        "th,td{text-align:left;vertical-align:top;padding:.5rem;border-bottom:1px solid #ccd3d6}"
    )
    digest = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    policy = f"default-src 'none'; script-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    sections = []
    for field in (
        "source",
        "conditions",
        "findings",
        "coverage",
        "details",
        "review",
        "inventory",
        "decisions",
    ):
        if field not in report:
            continue
        sections.append(
            f"<section><h2>{field.title()}</h2><pre>"
            f"{escape(json_text(report[field]))}</pre></section>"
        )
    return (
        '<!doctype html><html lang="en"><head>'
        f'<meta http-equiv="Content-Security-Policy" content="{escape(policy, quote=True)}">'
        '<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>MCPRADAR audit</title><style>{css}</style></head><body>"
        f"<h1>MCPRADAR · {escape(report.get('observation', 'audit'))}</h1><p>{escape(report['observedAt'])} · "
        f"{escape(report['action'])}</p><p>{escape(report['scope'])}</p>"
        + _installation_table(report)
        + _tool_parameter_table(report)
        + "".join(sections)
        + "</body></html>"
    )
