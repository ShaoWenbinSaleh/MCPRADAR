"""Summarize an operator-provided independent evaluation ledger, without pooling cohorts."""

import json
import math
from pathlib import Path
from statistics import median


def _ratio(passed, total):
    if not total:
        return {"passed": 0, "denominator": 0, "rate": None, "wilson95": None}
    p, z = passed / total, 1.959963984540054
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    margin = (
        z
        * math.sqrt(p * (1 - p) / total + z * z / (4 * total**2))
        / (1 + z * z / total)
    )
    return {
        "passed": passed,
        "denominator": total,
        "rate": p,
        "wilson95": [max(0, centre - margin), min(1, centre + margin)],
    }


def _independent_votes(row, key):
    votes = row.get("reviews", [])
    if not isinstance(votes, list):
        raise ValueError("reviews must be a list")
    independent = [
        v
        for v in votes
        if isinstance(v, dict)
        and v.get("reviewer")
        and v.get("evidence")
        and (not isinstance(v["evidence"], str) or v["evidence"].strip())
        and type(v.get(key)) is bool
    ]
    if not all(isinstance(v["reviewer"], str) and v["reviewer"].strip() for v in independent):
        raise ValueError("Reviewer identities must be strings")
    if len({v["reviewer"].strip() for v in independent}) != len(independent):
        raise ValueError("Duplicate reviewer identity")
    return [v[key] for v in independent]


def _decision(votes):
    if len(votes) < 2:
        return None
    if votes[0] == votes[1]:
        return votes[0]
    return votes[2] if len(votes) >= 3 else None


def evaluate(path):
    path = Path(path)
    if path.stat().st_size > 8 << 20:
        raise ValueError("Evaluation ledger exceeds size limit")
    ledger = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(ledger, dict) or not isinstance(ledger.get("cases"), list):
        raise ValueError("Expected a ledger containing a cases array")
    seen = set()
    natural = []
    holdout = []
    historical = []
    for row in ledger["cases"]:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("id"), str)
            or not row["id"].strip()
            or row["id"].strip() in seen
        ):
            raise ValueError("Every case requires a unique ID")
        seen.add(row["id"].strip())
        group = row.get("cohort")
        if group == "natural":
            if row.get("suggestedSeverity") in ("medium", "high", "critical"):
                natural.append(row)
        elif group == "holdout":
            if type(row.get("hit")) is not bool:
                raise ValueError(
                    "Holdout hit must be boolean; count parse failures as misses"
                )
            holdout.append(row)
        elif group == "historical":
            historical.append(
                {
                    "id": row["id"],
                    "verifiedOriginal": row.get("verifiedOriginal") is True,
                    "hit": row.get("hit"),
                }
            )
        else:
            raise ValueError("Unknown evaluation cohort")
    result = {"historical": historical, "natural": {}}
    for key in ("fact", "judgment"):
        ballots = [_independent_votes(row, key) for row in natural]
        votes = [_decision(v) for v in ballots]
        decided = [v for v in votes if v is not None]
        result["natural"][key] = {
            **_ratio(sum(decided), len(decided)),
            "undecided": len(votes) - len(decided),
            "singleReviewer": sum(len(v) == 1 for v in ballots),
            "conservativeRate": sum(decided) / len(votes) if votes else None,
            "threshold": "insufficient_evidence"
            if len(decided) < 20
            else "met"
            if sum(decided) / len(decided) >= 0.8
            else "below",
        }
    result["holdout"] = _ratio(sum(row["hit"] for row in holdout), len(holdout))
    result["holdout"]["threshold"] = (
        "insufficient_evidence"
        if len(holdout) < 24
        else "met"
        if result["holdout"]["rate"] >= 0.85
        else "below"
    )

    def grouped(rows, field, summarize):
        buckets = {}
        for row in rows:
            label = row.get(field, "unspecified")
            if not isinstance(label, str):
                raise ValueError(f"Expected a string {field}")
            buckets.setdefault(label, []).append(row)
        return {label: summarize(group) for label, group in sorted(buckets.items())}

    def judgments(rows):
        result = {}
        for key in ("fact", "judgment"):
            votes = [_decision(_independent_votes(row, key)) for row in rows]
            decided = [vote for vote in votes if vote is not None]
            result[key] = {
                **_ratio(sum(decided), len(decided)),
                "undecided": len(rows) - len(decided),
            }
        return result

    result["naturalByProject"] = grouped(natural, "project", judgments)
    result["naturalHigh"] = judgments(
        [r for r in natural if r["suggestedSeverity"] == "high"]
    )
    for field in ("category", "origin"):
        result["holdout"]["by" + field.title()] = grouped(
            holdout, field, lambda rows: _ratio(sum(r["hit"] for r in rows), len(rows))
        )
    durations = ledger.get("reportReviewMinutes", [])
    if not isinstance(durations, list) or any(
        type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in durations
    ):
        raise ValueError("Expected nonnegative finite review durations")
    result["reviewTime"] = {
        "count": len(durations),
        "medianMinutes": median(durations) if durations else None,
        "p90Minutes": sorted(durations)[math.ceil(len(durations) * 0.9) - 1]
        if durations
        else None,
    }
    result["reviewTime"]["threshold"] = (
        "insufficient_evidence"
        if len(durations) < 20
        else "met"
        if median(durations) <= 15
        else "below"
    )
    teams = ledger.get("teams", [])
    if (
        not isinstance(teams, list)
        or any(
            not isinstance(t, dict)
            or not isinstance(t.get("id"), str)
            or not t["id"].strip()
            or type(t.get("usedForUpgradeDecision")) is not bool
            or type(t.get("continueUse")) is not bool
            for t in teams
        )
        or len({t["id"].strip() for t in teams}) != len(teams)
    ):
        raise ValueError(
            "Teams require unique IDs and boolean usedForUpgradeDecision and continueUse"
        )
    used = [t for t in teams if t["usedForUpgradeDecision"]]
    continued = sum(t["continueUse"] for t in used)
    result["pilot"] = {
        "teamsMakingDecisions": len(used),
        "teamsContinuing": continued,
        "threshold": "insufficient_evidence"
        if len(teams) < 3
        else "met"
        if len(used) >= 3 and continued >= 2
        else "below",
    }
    return result
