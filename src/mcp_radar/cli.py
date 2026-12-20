"""MCPRADAR: independent MCP artifact, deployment and protocol audits."""

import argparse
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .commands import (
    CONFIG_FIELDS,
    add_commands,
    config_options,
    execute,
    output_options,
)
from .coverage import required_checks_satisfied
from .pipeline import KINDS, NpmAcquisitionError, build_scan, ingest, inspect_source
from .remote import audit_url
from .report import first_report, html_text, json_text
from .summary import text_summary
from .workspace import Workspace


def write_output(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Also avoids leaving a partially written report on interruption.
    with tempfile.NamedTemporaryFile(
        dir=path.parent, mode="w", encoding="utf-8", delete=False
    ) as output:
        temporary = Path(output.name)
        try:
            output.write(content)
            output.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def first_audit(kind, value, **options):
    if options and kind != "config":
        raise ValueError("Client configuration options require --kind config")
    with tempfile.TemporaryDirectory() as tmp:
        ws = Workspace(tmp, create=True)
        try:
            if kind == "endpoint":
                raw = audit_url(value)
                # Only the sanitized endpoint belongs in identities or local reports.
                src = ingest(ws, kind, raw["source"]["url"])
            else:
                src = ingest(ws, kind, value, **options)
                raw = inspect_source(ws, src)
            with ws.transaction():
                return ws.save_report(build_scan(ws, src, raw))
        except NpmAcquisitionError as exc:
            coverage = {
                "acquisition": "failed",
                "static_source": "not_run",
                "runtime": "not_run",
            }
            if exc.stage == "package_integrity":
                coverage.update(acquisition="complete", package_integrity="failed")
            return first_report(
                {
                    "source": {"kind": "npm", "input": value},
                    "coverage": coverage,
                    "details": {"error": str(exc)},
                    "findings": [],
                },
                "npm",
            )
        except PermissionError as exc:
            return first_report(
                {
                    "source": {"kind": kind},
                    "findings": [],
                    "coverage": {"offline_inspection": "not_run"},
                    "details": {
                        "status": "permission_or_capability_unavailable",
                        "reason": str(exc),
                    },
                },
                kind,
            )
        finally:
            ws.db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-radar", description=__doc__)
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--workspace",
        "-w",
        type=Path,
        default=Path(os.environ.get("MCP_RADAR_WORKSPACE", ".mcp-radar")),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    add_commands(commands)
    audit = commands.add_parser(
        "audit", help="Run a first audit without a baseline or workspace"
    )
    audit.add_argument(
        "input", help="MCP URL, package specification, or local artifact"
    )
    audit.add_argument(
        "--kind", choices=KINDS, help="Select a source adapter explicitly"
    )
    config_options(audit)
    output_options(audit)
    args = parser.parse_args(argv)
    try:
        if getattr(args, "output", None):
            out = args.output.resolve()
            root = args.workspace.resolve()
            if (
                out.is_relative_to(root / "blobs")
                or out.name.startswith("radar.sqlite3")
                and out.parent == root
            ):
                parser.error("cannot overwrite a workspace data file")
            inputs = []
            if args.command == "audit":
                if "://" not in args.input:
                    inputs.append(Path(args.input))
                inputs.extend([args.receipt_path, args.signature_path, args.trusted_key_path])
                if args.launch_root:
                    inputs.append(args.launch_root / "package.json")
            if any(path and out == path.resolve() for path in inputs):
                parser.error("report output must differ from input")
        if args.command == "audit":
            kind = args.kind or (
                "endpoint"
                if args.input.lower().startswith(("http://", "https://"))
                else "npm"
            )
            report = first_audit(
                kind,
                args.input,
                **{
                    k: getattr(args, k)
                    for k in CONFIG_FIELDS
                    if getattr(args, k) is not None
                },
            )
        else:
            report = execute(args)
        fmt = getattr(args, "format", None) or (
            "text"
            if args.command in ("audit", "report")
            and not getattr(args, "output", None)
            and sys.stdout.isatty()
            else "json"
        )
        if fmt == "text" and not _is_report(report):
            fmt = "json"
        content = (
            html_text(report)
            if fmt == "html"
            else text_summary(report)
            if fmt == "text"
            else json_text(report)
        ) + "\n"
        if getattr(args, "output", None):
            write_output(args.output, content)
        else:
            sys.stdout.write(content)
    except BrokenPipeError:
        return 0
    except PermissionError as exc:
        print(f"Permission or capability unavailable: {exc}", file=sys.stderr)
        return 4
    except ValueError as exc:
        print(f"Invalid input: {exc}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, subprocess.TimeoutExpired) as exc:
        print(f"Audit I/O failed ({type(exc).__name__})", file=sys.stderr)
        return 5
    if report.get("status") == "cleanup_pending" or report.get("details", {}).get(
        "status"
    ) in {
        "cleanup_pending",
        "permission_or_capability_unavailable",
    }:
        return 4
    return verdict_exit(report, getattr(args, "fail_on", "incomplete"))


def _is_report(value):
    return isinstance(value, dict) and ("coverage" in value or "requiredChecks" in value)


def verdict_exit(report, fail_on="incomplete"):
    """Exit status for a produced report, chosen by --fail-on."""
    if not _is_report(report) or fail_on == "never":
        return 0
    if fail_on == "review":
        return 1 if report.get("action") in ("review_current", "review_upgrade") else 0
    if not report.get("coverage") or not required_checks_satisfied(report):
        return 3
    return 0
