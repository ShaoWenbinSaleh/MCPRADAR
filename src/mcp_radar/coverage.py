"""Coverage evidence used for decisions and comparisons, including stored reports."""


def check_satisfied(report, check):
    state = report["coverage"].get(check)
    if state != "not_applicable":
        return state == "complete"
    details = report.get("details", {})
    reasons = details.get("notApplicableReasons", {})
    reason = reasons.get(check) if isinstance(reasons, dict) else None
    if isinstance(reason, str) and reason.strip():
        return True
    # Older local npm and provenance reports already recorded the basis elsewhere.
    if check == "package_integrity":
        return report.get("source", {}).get("kind") == "npm" and details.get("integrity") == "local digest only"
    proof = details.get("provenance")
    return check == "provenance" and isinstance(proof, dict) and proof.get("status") == "absent"


def required_checks(report):
    coverage = report.get("coverage", {})
    checks = set(report.get("requiredChecks", coverage))
    # Older scans added these results after freezing the initial checklist.
    checks.update({"serviceAttribution", "registry_release_identity"} & coverage.keys())
    return checks


def required_checks_satisfied(report, checks=None):
    if checks is None:
        checks = required_checks(report)
    return (any(report["coverage"].get(k) == "complete" for k in checks)
            and all(check_satisfied(report, k) for k in checks))
