"""Emit per-object decisions scoped to this report or comparison."""

from .coverage import required_checks_satisfied
from .workspace import stable_id


def attach_decisions(report):
    rid = report["reportId"]
    decisions = []
    if report["observation"] == "comparison":
        for change in report["details"]["changes"]:
            action = (
                "insufficient_evidence"
                if change["state"] in ("unknown", "ambiguous")
                else "review_upgrade"
            )
            decisions.append(
                _decision(rid, change["objectId"], action, change["state"])
            )
    else:
        for oid, rows in report.get("inventory", {}).items():
            attrs = rows[0]["attributes"]
            if len(rows) > 1 or rows[0].get("attribution") == "ambiguous":
                action, reason = "insufficient_evidence", "ambiguous identity"
            elif rows[0]["kind"] == "finding" and attrs.get("severity") in (
                "critical",
                "high",
                "medium",
            ):
                action, reason = "review_current", "observed review signal"
            elif (not required_checks_satisfied(report)
                  or (rows[0]["check"] != "findings"
                      and report["coverage"].get(rows[0]["check"]) != "complete")):
                action, reason = "insufficient_evidence", "incomplete object check"
            else:
                action = (
                    "use_with_conditions"
                    if report.get("conditions")
                    else "no_issue_found"
                )
                reason = "limited to recorded checks and observation context"
            decisions.append(_decision(rid, oid, action, reason))
    root_id = stable_id(
        "obj/v1",
        report.get("subjectId", ""),
        report.get("serviceKey", ""),
        "service",
        "",
    )
    decisions.append(
        _decision(
            rid, root_id, report["action"], "aggregate coverage, metadata and findings"
        )
    )
    report["decisions"] = decisions
    report["driverObjectIds"] = [
        d["objectId"] for d in decisions if d["action"] == report["action"]
    ]
    return report


def _decision(report_id, oid, action, reason):
    return {
        "decisionId": stable_id("decision/v1", report_id, oid, "1"),
        "objectId": oid,
        "policyVersion": "1",
        "action": action,
        "reason": reason,
    }
