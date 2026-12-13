"""Audit the fixed corpus and report real-world yield per input kind.

Usage:
    python benchmarks/run.py [--corpus benchmarks/corpus.json] [--out benchmarks/results/DATE]
                             [--only ID ...] [--jobs 4] [--timeout 600]

Each entry is audited with the installed ``mcp-radar`` (or ``python -m mcp_radar``) into
``<out>/<id>.json``. ``<out>/summary.json`` and ``<out>/SUMMARY.md`` record, per entry and
per kind, whether acquisition succeeded, how many tools, startup conditions and
credential variables were found, and which required checks stayed incomplete.

The yields measure whether the tool produced evidence, not whether that evidence is
correct: spot-check reports against the audited source before quoting them.
"""

import argparse
import concurrent.futures
import json
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ACQUISITION_CHECKS = ("acquisition", "input", "initialize", "config_projection")


def command():
    exe = shutil.which("mcp-radar")
    return [exe] if exe else [sys.executable, "-m", "mcp_radar"]


def audit(entry, out, timeout):
    path = out / f"{entry['id']}.json"
    started = time.monotonic()
    try:
        run = subprocess.run(
            [*command(), "audit", "--kind", entry["kind"], entry["input"],
             "--format", "json", "-o", str(path)],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        code, error = run.returncode, run.stderr.strip()[-300:]
    except subprocess.TimeoutExpired:
        code, error = None, f"timed out after {timeout}s"
    elapsed = round(time.monotonic() - started, 1)
    row = {**entry, "exitCode": code, "seconds": elapsed}
    if not path.exists():
        return {**row, "acquired": False, "error": error or "no report written"}
    report = json.loads(path.read_text())
    details = report.get("details", {})
    coverage = report.get("coverage", {})
    tools = details.get("toolDeclarations")
    if isinstance(details.get("objects"), dict):
        tools = details["objects"].get("tools", [])
    acquired = any(coverage.get(c) == "complete" for c in ACQUISITION_CHECKS) or (
        entry["kind"] == "oci" and coverage.get("input") == "complete"
    )
    return {
        **row,
        "acquired": acquired,
        "action": report.get("action"),
        "tools": len(tools or []),
        "tracedTools": sum(1 for t in tools or [] if t.get("attribution") != "definition_shape"),
        "conditions": len(details.get("installationConditions", [])),
        "switches": len(details.get("declaredSwitches", [])),
        "credentials": len(details.get("credentialRequirements", [])),
        "reviewFindings": sum(
            1 for f in report.get("findings", [])
            if f.get("severity", "medium") in ("medium", "high", "critical")
        ),
        "incomplete": sorted(
            k for k in report.get("requiredChecks", [])
            if coverage.get(k) not in ("complete", "not_applicable")
        ),
        "error": (details.get("errors") or details.get("error") or None),
    }


def pct(part, whole):
    return f"{part}/{whole} ({100 * part // whole}%)" if whole else "-"


def summarise(rows):
    by_kind = defaultdict(list)
    for row in rows:
        by_kind[row["kind"]].append(row)
    kinds = {}
    for kind, items in sorted(by_kind.items()):
        acquired = [r for r in items if r["acquired"]]
        kinds[kind] = {
            "entries": len(items),
            "acquired": len(acquired),
            "withTools": sum(1 for r in acquired if r.get("tools")),
            "withTracedTools": sum(1 for r in acquired if r.get("tracedTools")),
            "withConditions": sum(1 for r in acquired if r.get("conditions")),
            "withSwitches": sum(1 for r in acquired if r.get("switches")),
            "withConditionsOrSwitches": sum(1 for r in acquired if r.get("conditions") or r.get("switches")),
            "withCredentials": sum(1 for r in acquired if r.get("credentials")),
            "withReviewFindings": sum(1 for r in acquired if r.get("reviewFindings")),
        }
    return kinds


def markdown(rows, kinds, scanner):
    lines = [f"# Benchmark results ({date.today().isoformat()}, {scanner})", "",
             ("Yield = share of entries where the audit produced that kind of evidence. "
              "It is not an accuracy or risk-detection rate."), "",
             "| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |",
             "|---|---|---|---|---|---|---|---|"]
    for kind, k in kinds.items():
        a = k["acquired"]
        lines.append(f"| {kind} | {pct(a, k['entries'])} | {pct(k['withTools'], a)} "
                     f"({pct(k['withTracedTools'], a)}) | "
                     f"{pct(k['withConditions'], a)} | {pct(k['withSwitches'], a)} | "
                     f"{pct(k['withConditionsOrSwitches'], a)} | {pct(k['withCredentials'], a)} | "
                     f"{pct(k['withReviewFindings'], a)} |")
    lines += ["", "| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |",
              "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        incomplete = ", ".join(r.get("incomplete", [])) or ("-" if r["acquired"] else str(r.get("error"))[:80])
        lines.append(f"| {r['id']} | {r['exitCode']} | {r.get('action', '-')} | {r.get('tools', '-')} | "
                     f"{r.get('conditions', '-')} | {r.get('switches', '-')} | {r.get('credentials', '-')} | "
                     f"{incomplete} | {r['seconds']} |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--corpus", type=Path, default=ROOT / "corpus.json")
    parser.add_argument("--out", type=Path, default=ROOT / "results" / date.today().isoformat())
    parser.add_argument("--only", nargs="*", help="Audit only these entry IDs")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)
    entries = json.loads(args.corpus.read_text())["entries"]
    if args.only:
        entries = [e for e in entries if e["id"] in set(args.only)]
    args.out.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        rows = list(pool.map(lambda e: audit(e, args.out, args.timeout), entries))
    scanner = subprocess.run([*command(), "--version"], capture_output=True, text=True, check=False).stdout.strip()
    kinds = summarise(rows)
    (args.out / "summary.json").write_text(
        json.dumps({"scanner": scanner, "date": date.today().isoformat(), "kinds": kinds, "entries": rows},
                   indent=2, default=str) + "\n")
    (args.out / "SUMMARY.md").write_text(markdown(rows, kinds, scanner))
    print(markdown(rows, kinds, scanner))
    return 0


if __name__ == "__main__":
    sys.exit(main())
