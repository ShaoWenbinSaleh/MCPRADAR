"""Replay source-reviewed PyPI credential classifications using pinned local wheels."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

EVIDENCE = Path(__file__).resolve().parents[2] / "evidence"
ROUNDS = {
    "pypi-credentials-2026-12-10": "retest",
    "pypi-credentials-round2": "retest",
    "pypi-credentials-round3": "binding-retest",
    "pypi-credentials-round4": "schema-retest",
    "pypi-credentials-round5": "log-map-retest",
    "pypi-credentials-round6": "retest",
}


def classifications(report):
    details = report["details"]
    rows = []
    for field, role in (("credentialRequirements", "requirement"), ("environmentSettings", "kind")):
        rows.extend((field, row["variable"], row[role]) for row in details.get(field, []))
    for row in details.get("credentialRequirements", []):
        for use in row.get("uses", []):
            fact = {k: v for k, v in use.items() if k != "evidence"}
            if "whenFalsy" in fact:
                fact["whenFalsy"] = sorted(set(fact["whenFalsy"]))
            rows.append(("credentialUse", row["variable"], json.dumps(fact, sort_keys=True)))
    summary = set(report.get("conditions", []))
    for condition in details.get("installationConditions", []):
        text = condition["condition"]
        if text not in summary:
            raise ValueError(f"installation condition missing from summary: {text}")
        rows.append(("installationCondition", text))
    for tool in details.get("toolDeclarations", []):
        rows.extend(("toolParameter", tool["name"], arg["name"], arg["argumentRequirement"])
                    for arg in tool.get("credentialLikeParameters", []))
    return sorted(rows)


def verify(wheel, sample, expected):
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if sample["immutableRef"] != "sha256:" + digest:
        raise ValueError(f"{wheel.name}: SHA-256 mismatch")
    proc = subprocess.run([sys.executable, "-m", "mcp_radar", "audit", "--kind", "pypi", str(wheel)],
                          check=False, capture_output=True, timeout=180)
    if proc.returncode not in (0, 3):
        raise ValueError(f"audit exited {proc.returncode}: {proc.stderr.decode(errors='replace')[:300]}")
    report = json.loads(proc.stdout)
    if report["coverage"].get("record_integrity") != "complete" or report["source"].get("sha256") != digest:
        raise ValueError("report did not verify this wheel")
    actual = classifications(report)
    if actual != expected:
        raise ValueError(f"classification mismatch\n  expected {expected}\n  observed {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+", help="directories containing the pinned wheels")
    args = parser.parse_args()
    failures = 0
    total = 0
    for folder, stage in ROUNDS.items():
        root = EVIDENCE / folder
        for sample in json.loads((root / "samples.json").read_text()):
            total += 1
            name = sample["name"]
            try:
                candidates = [p / sample["filename"] for p in args.directories]
                wheel = next((p for p in candidates if p.is_file()), None)
                if wheel is None:
                    raise ValueError(f"missing {sample['filename']}")
                expected = json.loads((root / stage / (name + ".json")).read_text())
                verify(wheel, sample, classifications(expected))
            except (ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
                print(f"FAIL {name}: {exc}", file=sys.stderr)
                failures += 1
            else:
                print(f"PASS {name} {sample['version']}")
    print(f"{total - failures}/{total} matched")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
