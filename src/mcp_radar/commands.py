"""Workspace command parser and dispatch, shared by the installed CLI and python -m."""

import argparse
import json
import os
from pathlib import Path

from . import __version__
from .compare import compare_reports
from .pipeline import KINDS, build_scan, ingest, inspect_source
from .workspace import Workspace, canonical, doctor, now, stable_id


def add_commands(sub):
    def cmd(name, help_):
        p = sub.add_parser(name, help=help_)
        p.add_argument("--workspace", "-w", type=Path, default=argparse.SUPPRESS)
        return p

    p = cmd("init", "Initialize a private local workspace")
    p.add_argument("dir", type=Path)
    p = cmd("backup", "Copy a consistent snapshot to a new private directory")
    p.add_argument("destination", type=Path)
    p = cmd("restore", "Restore a private snapshot to a new directory")
    p.add_argument("snapshot", type=Path)
    p.add_argument("destination", type=Path)
    p = cmd("evaluate", "Summarize an independently labeled evaluation ledger")
    p.add_argument("ledger", type=Path)
    p = cmd("doctor", "Show local filesystem and adapter availability")
    p.add_argument("dir", type=Path, nargs="?")
    p = cmd("ingest", "Pin an input in the workspace")
    p.add_argument("kind", choices=KINDS)
    p.add_argument("input")
    p.add_argument("--subject", help="Stable alias for versions of the same subject")
    config_options(p)
    p = cmd("inspect", "Inspect an immutable source offline")
    p.add_argument("source")
    fail_on_option(p)
    p = cmd("map-service", "Resolve a service anchor to an existing service key")
    p.add_argument("source")
    p.add_argument("mapping", help="anchor=serviceKey")
    p = cmd(
        "assess",
        "Correlate a saved client configuration scan with artifact and endpoint scans",
    )
    p.add_argument("config")
    p.add_argument("scans", nargs="+")
    fail_on_option(p)
    p = cmd("list", "List registered sources and latest report revisions")
    p.add_argument("--limit", type=int, default=50)
    p = cmd("compare", "Compare two saved scans or two observations")
    p.add_argument("base")
    p.add_argument("head")
    p.add_argument(
        "--deployment",
        help="Configuration scan carrying previously approved tool scopes",
    )
    p.add_argument("--server", help="Exact server label in the supplied configuration")
    fail_on_option(p)
    p = cmd("report", "Read a saved report revision")
    p.add_argument("id")
    p.add_argument("--revision", type=int)
    output_options(p)
    p = cmd("review", "Append a decision to a report")
    p.add_argument("id")
    p.add_argument("--expected-revision", type=int, required=True)
    p.add_argument(
        "--decision",
        choices=("accept", "defer", "dispute", "request_changes"),
        required=True,
    )
    p.add_argument("--reason", required=True)
    p.add_argument("--object", help="Object ID of the finding being adjudicated")
    p.add_argument(
        "--severity",
        choices=("info", "low", "medium", "high", "critical"),
        help="Confirmed severity of the selected finding",
    )
    p = cmd("auth", "Authenticate to an MCP resource using OAuth")
    p.add_argument("operation", choices=["login"])
    p.add_argument("endpoint")
    auth_options(p)
    p = cmd("grant", "Grant a time-limited, digest-bound execution profile")
    p.add_argument("source")
    p.add_argument("--expires", required=True)
    p.add_argument("--profile", required=True)
    p.add_argument("--mode", choices=("stdio", "runtime"), default="stdio")
    p.add_argument(
        "--guest-os",
        choices=("linux", "macos", "windows"),
        help="Bind this grant to the given guest OS",
    )
    p = cmd("revoke", "Revoke execution authorization")
    p.add_argument("grant")
    p = cmd("reconcile", "Query a VM destruction receipt and record the outcome")
    p.add_argument("run_id")
    p.add_argument(
        "--runner-socket", type=Path, default=os.environ.get("MCP_RADAR_RUNNER_SOCKET")
    )
    p = cmd("observe", "Collect an independent observation")
    p.add_argument("source")
    p.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse", "runtime"),
        default="streamable-http",
    )
    p.add_argument("--profile")
    p.add_argument("--grant")
    p.add_argument("--guest-os", choices=("linux", "macos", "windows"))
    p.add_argument(
        "--runner-socket", type=Path, default=os.environ.get("MCP_RADAR_RUNNER_SOCKET")
    )
    p.add_argument("--auth", choices=("none", "memory", "stored"), default="none")
    fail_on_option(p)
    auth_options(p)


FAIL_ON_HELP = (
    "When to exit non-zero for a produced report: 'incomplete' (default) exits 3 if a "
    "required check is incomplete; 'review' exits 1 only if a finding or change needs "
    "review; 'never' exits 0 whenever a report is produced"
)


def fail_on_option(p):
    p.add_argument(
        "--fail-on",
        choices=("incomplete", "review", "never"),
        default="incomplete",
        help=FAIL_ON_HELP,
    )


def output_options(p):
    p.add_argument(
        "--format",
        choices=("text", "json", "html"),
        help="Output format; defaults to a text summary on a terminal and JSON otherwise",
    )
    p.add_argument("-o", "--output", type=Path, help="Write report to this file")
    fail_on_option(p)


CONFIG_FIELDS = (
    "receipt_path",
    "signature_path",
    "trusted_key_path",
    "client",
    "client_version",
    "config_scope",
    "launch_root",
)


def config_options(p):
    from .config import CLIENTS

    p.add_argument(
        "--client", choices=CLIENTS, help="Client schema of the supplied configuration"
    )
    p.add_argument("--client-version", help="Operator-supplied client version")
    p.add_argument("--config-scope", choices=("user", "project"))
    p.add_argument(
        "--launch-root",
        type=Path,
        help="Known npm project root for resolving an explicit node entry",
    )
    p.add_argument(
        "--receipt-path",
        type=Path,
        help="F2 JSON policy receipt; v2 binds the complete input configuration, v1 supports fully projected anonymous public routes",
    )
    p.add_argument(
        "--signature-path",
        type=Path,
        help="Detached OpenSSL SHA-256 signature for the receipt message",
    )
    p.add_argument(
        "--trusted-key-path",
        type=Path,
        help="Independent policy issuer's trusted PEM public key",
    )


def auth_options(p):
    p.add_argument("--client-id")
    p.add_argument("--metadata-url")


def run_observation(ws, src, args):
    if args.transport in ("stdio", "runtime"):
        from .runtime import observe_runtime

        if not src["digest"] or not args.profile or not args.grant:
            raise PermissionError(
                "Runtime observation requires an artifact, profile and grant"
            )

        def lookup(gid):
            grant = ws.get_grant(gid)
            return grant if grant and grant["sourceId"] == src["sourceId"] else None

        def record_state(run_id, status):
            ws.event(
                "runner-state",
                {
                    "runId": run_id,
                    "status": status,
                    "sourceId": src["sourceId"],
                    "sha256": src["digest"],
                    "profile": args.profile,
                    "mode": args.transport,
                    "grantId": args.grant,
                },
            )

        return observe_runtime(
            ws.blobs / src["digest"],
            src["digest"],
            args.profile,
            args.grant,
            lookup,
            mode=args.transport,
            runner_socket=args.runner_socket,
            guest_os=args.guest_os,
            record_state=record_state,
        )
    if src["kind"] != "endpoint":
        raise ValueError("HTTP observation requires an endpoint source")
    from .auth import load_credential, login
    from .remote import observe_endpoint

    url = src["metadata"]["url"]
    cred = None
    if args.auth == "memory":
        cred = login(url, args.client_id, persist=False, metadata_url=args.metadata_url)
    elif args.auth == "stored":
        cred = load_credential(url)
    return observe_endpoint(url, args.transport, cred)


def execute(args):
    root = args.workspace
    if args.command == "evaluate":
        from .evaluation import evaluate

        return evaluate(args.ledger)
    if args.command == "doctor":
        return doctor(args.dir or root)
    if args.command == "auth":
        from .auth import login

        cred = login(args.endpoint, args.client_id, metadata_url=args.metadata_url)
        return {"resource": cred.resource, "identity": cred.identity}
    if args.command == "init":
        ws = Workspace(args.dir, create=True)
        ws.db.close()
        return doctor(args.dir)
    ws = Workspace(args.snapshot if args.command == "restore" else root,
                   read_only=args.command in {"backup", "restore"})
    try:
        return dispatch(ws, args)
    finally:
        ws.db.close()


def dispatch(ws, args):
    if args.command == "reconcile":
        from .runtime import reconcile_run

        result = reconcile_run(args.run_id, args.runner_socket)
        ws.event("runner-reconciliation", result)
        return result
    if args.command in ("backup", "restore"):
        from .backup import copy_workspace

        return copy_workspace(ws, args.destination, restore=args.command == "restore")
    if args.command == "list":
        if not 1 <= args.limit <= 1000:
            raise ValueError("Limit must be 1–1000")
        sources = [
            json.loads(row[0])
            for row in ws.db.execute(
                "SELECT data FROM sources ORDER BY rowid DESC LIMIT ?", (args.limit,)
            )
        ]
        reports = [
            {"reportId": r, "revision": n}
            for r, n in ws.db.execute(
                "SELECT id,MAX(revision) FROM reports GROUP BY id ORDER BY MAX(rowid) DESC LIMIT ?",
                (args.limit,),
            )
        ]
        runs = [
            {"runId": run, "status": state}
            for run, state in ws.db.execute(
                "SELECT run,status FROM (SELECT json_extract(data,'$.runId') run, "
                "json_extract(data,'$.status') status, seq, "
                "row_number() OVER (PARTITION BY json_extract(data,'$.runId') ORDER BY seq DESC) n "
                "FROM events WHERE operation IN ('runner-state','runner-reconciliation')) "
                "WHERE n=1 ORDER BY seq DESC LIMIT ?",
                (args.limit,),
            )
        ]
        return {"sources": sources, "reports": reports, "recentVmRuns": runs}
    if args.command == "assess":
        from .assessment import assess

        return ws.save_report(
            assess(ws.report(args.config), [ws.report(i) for i in args.scans])
        )
    if args.command == "ingest":
        return ingest(
            ws,
            args.kind,
            args.input,
            args.subject,
            **{k: getattr(args, k) for k in CONFIG_FIELDS},
        )
    if args.command in ("inspect", "observe"):
        src = ws.source(args.source)
        job = args.command + ":" + src["sourceId"]
        with ws.lease(job) as token:
            try:
                raw = (
                    inspect_source(ws, src)
                    if args.command == "inspect"
                    else run_observation(ws, src, args)
                )
            except PermissionError as exc:
                from .runtime import CleanupPending

                status = (
                    "cleanup_pending"
                    if isinstance(exc, CleanupPending)
                    else "permission_or_capability_unavailable"
                )
                source = {"kind": src["kind"]}
                field = "offline_inspection"
                if args.command == "observe":
                    if args.transport in ("stdio", "runtime"):
                        source = {
                            "kind": "runtime",
                            "transport": args.transport,
                            "profile": args.profile,
                            "sha256": src["digest"],
                        }
                        if args.guest_os:
                            source["requestedGuestOS"] = args.guest_os
                        field = "runtime"
                    else:
                        source = {
                            "kind": "url",
                            "url": src["metadata"]["url"],
                            "transport": args.transport,
                        }
                        field = "initialize"
                raw = {
                    "source": source,
                    "findings": [],
                    "coverage": {field: "not_run"},
                    "details": {"status": status, "reason": str(exc)},
                    "scope": "Requested operation unavailable; no positive coverage can be claimed.",
                }
                if isinstance(exc, CleanupPending):
                    raw["details"]["runId"] = exc.run_id
                ws.event(status, {"source": src["sourceId"], **raw["details"]})
            with ws.transaction():
                ws.fence(job, token)
                return ws.save_report(build_scan(ws, src, raw))
    if args.command == "report":
        return ws.report(args.id, args.revision)
    if args.command == "review":
        return ws.review(
            args.id,
            args.expected_revision,
            args.decision,
            args.reason,
            object_id=args.object,
            severity=args.severity,
        )
    if args.command == "compare":
        with ws.transaction():
            baseline, candidate = ws.report(args.base), ws.report(args.head)
            doc = compare_reports(baseline, candidate)
            if bool(args.deployment) != bool(args.server):
                raise ValueError("Use --deployment and --server together")
            if args.deployment:
                from .assessment import link_change_grants

                link_change_grants(
                    doc, baseline, candidate, ws.report(args.deployment), args.server
                )
            doc.update(observedAt=now(), scannerVersion=__version__)
            return ws.save_report(doc)
    if args.command == "grant":
        return ws.grant(
            ws.source(args.source),
            args.profile,
            args.expires,
            args.mode,
            guest_os=args.guest_os,
        )
    if args.command == "revoke":
        return ws.revoke(args.grant)
    if args.command == "map-service":
        src = ws.source(args.source)
        label, sep, key = args.mapping.rpartition("=")
        if not sep or not label or not key:
            raise ValueError("Mapping must have the form anchor=serviceKey")
        anchor = canonical(["bin", label]) if label != "singleton" else label
        raw = inspect_source(ws, src)
        entries = raw["details"].get("entrypoints", [])
        labels = (
            set(entries)
            if isinstance(entries, dict)
            else {
                e["label"]
                for e in entries
                if isinstance(e, dict) and "label" in e and e["label"] != "(main)"
            }
        )
        if label not in (labels or {"singleton"}):
            raise ValueError("The specified entry does not appear in this source")
        current = [
            ws.report(row[0])
            for row in ws.db.execute("SELECT DISTINCT id FROM reports")
        ]
        scans = {
            r["reportId"]: r
            for r in current
            if r.get("sourceId") == src["sourceId"]
            and r.get("observation") == "first_seen"
            and "runtime" != r["source"].get("kind")
        }
        if not scans:
            raise ValueError("Inspect this source before mapping its service")
        subject = next(iter(scans.values()))["subjectId"]
        sid = stable_id(subject, src["kind"])
        with ws.transaction():
            if (
                not sep
                or not ws.db.execute(
                    "SELECT 1 FROM services WHERE subject=? AND key=?", (sid, key)
                ).fetchone()
            ):
                raise ValueError(
                    "Mapping requires an existing service key in this subject"
                )
            ws.db.execute(
                "INSERT OR REPLACE INTO services VALUES(?,?,?)", (sid, anchor, key)
            )
            ws.event("map-service", [src["sourceId"], anchor, key])
            updated = ws.save_report(build_scan(ws, src, raw))
            recalculated = []
            for c in current:
                if c.get("observation") != "comparison" or not (
                    c["baseline"] in scans or c["candidate"] in scans
                ):
                    continue
                left = (
                    updated
                    if c["baseline"] in scans
                    else ws.report(c["baseline"], c.get("baselineRevision", 1))
                )
                right = (
                    updated
                    if c["candidate"] in scans
                    else ws.report(c["candidate"], c.get("candidateRevision", 1))
                )
                d = compare_reports(left, right)
                d.update(
                    observedAt=now(),
                    scannerVersion=__version__,
                    supersedes=c["reportId"],
                )
                recalculated.append(ws.save_report(d)["reportId"])
        return {
            "sourceId": src["sourceId"],
            "anchor": anchor,
            "serviceKey": key,
            "updatedScan": updated["reportId"],
            "recomputedComparisons": recalculated,
        }
    raise ValueError("Unknown command")
