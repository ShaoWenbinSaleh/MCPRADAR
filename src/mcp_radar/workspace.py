"""Local content-addressed workspace. Reports are immutable revision records."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid


def canonical(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def stable_id(*parts):
    data = json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def filesystem(path):
    existing = path.resolve()
    while not existing.exists():
        existing = existing.parent
    if sys.platform == "darwin":
        device = os.stat(existing).st_dev
        mounts = subprocess.check_output(["/sbin/mount"], text=True, timeout=5)
        for line in mounts.splitlines():
            head, sep, options = line.rpartition(" (")
            if sep and " on " in head:
                mount = Path(head.split(" on ", 1)[1])
                try:
                    if mount.stat().st_dev == device:
                        return options.split(",", 1)[0].rstrip(")")
                except OSError:
                    continue
        return "unknown"
    elif sys.platform.startswith("linux"):
        cmd = ["stat", "-f", "-c", "%T", str(existing)]
    elif os.name == "nt":
        import ctypes

        drive_type = ctypes.windll.kernel32.GetDriveTypeW(str(existing.anchor))
        return {3: "local", 4: "network", 6: "tmpfs"}.get(drive_type, "unknown")
    else:
        return "unknown"
    check = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    return check.stdout.strip().lower() if check.returncode == 0 else "unknown"


def parser_versions():
    versions = {"python": sys.version.split()[0]}
    for package in (
        "tree-sitter",
        "tree-sitter-javascript",
        "tree-sitter-typescript",
        "tree-sitter-go",
        "tree-sitter-rust",
        "tree-sitter-swift",
        "lief",
        "capstone",
    ):
        try:
            versions[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def doctor(root):
    fs = filesystem(root)
    local = fs in {
        "apfs",
        "hfs",
        "local",
        "ext2/ext3",
        "ext4",
        "xfs",
        "btrfs",
        "zfs",
        "overlayfs",
        "overlay",
        "tmpfs",
        "f2fs",
        "ufs",
        "ramfs",
        "bcachefs",
    }
    sync = any(
        part in str(root.resolve()).lower()
        for part in (
            "dropbox",
            "onedrive",
            "mobile documents",
            "icloud",
            "cloudstorage",
        )
    )
    return {
        "workspace": str(root.resolve()),
        "filesystem": fs,
        "localFilesystem": local,
        "parserVersions": parser_versions(),
        "runtimeProviders": {
            "linux": {
                "provider": "bundled-qemu",
                "requires": "provisioned guest image, profile and broker socket",
            },
            "macos": {
                "provider": "bundled-tart",
                "requires": "Apple Silicon, Tart, a sealed macOS ARM64 guest with a guest agent, and a private broker socket",
            },
            "windows": {
                "provider": "external_required",
                "requires": "dedicated Windows guest provider and licensed image",
            },
        },
        "cloudSyncWarning": sync,
        "initialized": (root / "radar.sqlite3").is_file(),
        "tools": {
            name: bool(shutil.which(name))
            for name in (
                "git",
                "node",
                "npm",
                "skopeo",
                "bwrap",
                "sandbox-exec",
                "docker",
                "openssl",
                "qemu-system-x86_64",
                "qemu-system-aarch64",
                "tart",
            )
        },
        "runnerSocket": bool(
            os.environ.get("MCP_RADAR_RUNNER_SOCKET")
            and Path(os.environ["MCP_RADAR_RUNNER_SOCKET"]).is_socket()
        ),
    }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources(id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reports(id TEXT, revision INTEGER, data TEXT NOT NULL,
 PRIMARY KEY(id,revision));
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS services(subject TEXT, anchor TEXT, key TEXT NOT NULL,
 PRIMARY KEY(subject,anchor));
CREATE TABLE IF NOT EXISTS jobs(key TEXT PRIMARY KEY, token TEXT NOT NULL, expires REAL);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, time TEXT, operation TEXT, data TEXT);
"""


class Workspace:
    def __init__(self, path, *, create=False, read_only=False):
        self.root = Path(path).resolve()
        if not doctor(self.root)["localFilesystem"]:
            raise ValueError("Workspace requires a recognized local filesystem")
        self.dbpath = self.root / "radar.sqlite3"
        if not create and not self.dbpath.is_file():
            raise ValueError("Workspace is not initialized; use init DIR")
        if (
            create
            and self.root.exists()
            and any(self.root.iterdir())
            and not self.dbpath.exists()
        ):
            raise ValueError("Use an empty directory for the private workspace")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name == "posix" and (self.root.stat().st_mode & 0o077):
            if create and not any(self.root.iterdir()):
                self.root.chmod(0o700)
            else:
                raise ValueError("Workspace must be private to its owner (mode 0700)")
        self.blobs = self.root / "blobs"
        if read_only:
            if not self.blobs.is_dir():
                raise ValueError("Workspace blob directory is missing")
            self.db = sqlite3.connect(self.dbpath.as_uri() + "?mode=ro", uri=True,
                                      timeout=10, isolation_level=None)
            return
        self.blobs.mkdir(mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(self.dbpath, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(_SCHEMA)

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        else:
            self.db.commit()

    def event(self, op, value):
        self.db.execute(
            "INSERT INTO events(time,operation,data) VALUES(?,?,?)",
            (now(), op, canonical(value)),
        )

    def blob(self, path, limit):
        if path.is_symlink() or not path.is_file():
            raise ValueError("Expected a regular input file")
        h = hashlib.sha256()
        total = 0
        with tempfile.NamedTemporaryFile(dir=self.blobs, delete=False) as tmp:
            partial = Path(tmp.name)
            try:
                flags = (
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_BINARY", 0)
                )
                with os.fdopen(os.open(path, flags), "rb") as source:
                    before = os.fstat(source.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
                        raise ValueError("Input exceeds artifact size limit")
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        total += len(block)
                        if total > limit:
                            raise ValueError("Input exceeds artifact size limit")
                        tmp.write(block)
                        h.update(block)
                    after = os.fstat(source.fileno())
                if (total, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
                    raise ValueError("Input changed during ingestion")
                digest = h.hexdigest()
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                os.replace(partial, self.blobs / digest)
                return digest
            finally:
                partial.unlink(missing_ok=True)

    def put_source(self, kind, subject, metadata, digest=None):
        # Keep different source proofs separate even when the release bytes match.
        id_ = "src-" + stable_id(kind, subject, digest, canonical(metadata))
        record = dict(
            sourceId=id_, kind=kind, subjectId=subject, digest=digest, metadata=metadata
        )
        self.db.execute(
            "INSERT OR IGNORE INTO sources VALUES(?,?)", (id_, canonical(record))
        )
        return record

    def source(self, source_id):
        row = self.db.execute(
            "SELECT data FROM sources WHERE id=?", (source_id,)
        ).fetchone()
        if not row:
            raise ValueError("Unknown source ID")
        return json.loads(row[0])

    def save_report(self, report):
        report = {**report, "reportId": "r-" + uuid.uuid4().hex, "revision": 1}
        from .decisions import attach_decisions

        attach_decisions(report)
        self.db.execute(
            "INSERT INTO reports VALUES(?,?,?)",
            (report["reportId"], 1, canonical(report)),
        )
        return report

    def report(self, report_id, revision=None):
        if revision is None:
            row = self.db.execute(
                "SELECT data FROM reports WHERE id=? ORDER BY revision DESC LIMIT 1",
                (report_id,),
            ).fetchone()
        else:
            row = self.db.execute(
                "SELECT data FROM reports WHERE id=? AND revision=?",
                (report_id, revision),
            ).fetchone()
        if not row:
            raise ValueError("Unknown report or revision")
        return json.loads(row[0])

    def review(self, rid, expected, decision, reason, *, object_id=None, severity=None):
        if not reason.strip():
            raise ValueError("A review requires a reason")
        with self.transaction():
            doc = self.report(rid)
            if expected != doc["revision"]:
                raise ValueError("Review revision conflict")
            review = {
                "decision": decision,
                "reason": reason,
                "at": now(),
                "actor": "local-owner:"
                + (str(os.getuid()) if hasattr(os, "getuid") else "current-user"),
            }
            if object_id:
                if not any(
                    d["objectId"] == object_id for d in doc.get("decisions", [])
                ):
                    raise ValueError("Object is absent from this report revision")
                review["objectId"] = object_id
            if severity:
                if not object_id or decision != "accept":
                    raise ValueError(
                        "Confirmed severity requires an accepted object and a reason"
                    )
                review["confirmedSeverity"] = severity
            doc.update(revision=expected + 1, review=review)
            self.db.execute(
                "INSERT INTO reports VALUES(?,?,?)", (rid, expected + 1, canonical(doc))
            )
            self.event("review", [rid, expected + 1, decision])
        return doc

    def grant(self, source, profile, expires_at, mode, *, guest_os=None):
        deadline = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if (
            not source["digest"]
            or deadline.tzinfo is None
            or deadline <= datetime.now(timezone.utc)
        ):
            raise ValueError(
                "A grant requires immutable bytes and a future UTC-offset expiry"
            )
        grant = dict(
            grantId="g-" + uuid.uuid4().hex,
            digest=source["digest"],
            sourceId=source["sourceId"],
            expiresAt=deadline.isoformat(),
            profile=profile,
            mode=mode,
            issuedAt=now(),
            revoked=False,
        )
        if guest_os:
            grant["guestOS"] = guest_os
        with self.transaction():
            self.db.execute(
                "INSERT INTO grants VALUES(?,?)", (grant["grantId"], canonical(grant))
            )
            self.event("grant", grant)
        return grant

    def get_grant(self, gid):
        # May be invoked from the runner monitoring thread.
        db = sqlite3.connect(self.dbpath)
        try:
            row = db.execute("SELECT data FROM grants WHERE id=?", (gid,)).fetchone()
            return json.loads(row[0]) if row else None
        finally:
            db.close()

    def revoke(self, gid):
        with self.transaction():
            grant = self.get_grant(gid)
            if not grant:
                raise ValueError("Unknown grant")
            grant["revoked"] = True
            self.db.execute(
                "UPDATE grants SET data=? WHERE id=?", (canonical(grant), gid)
            )
            self.event("revoke", gid)
        return grant

    @contextmanager
    def lease(self, key):
        token = uuid.uuid4().hex
        with self.transaction():
            self.db.execute(
                "DELETE FROM jobs WHERE key=? AND expires<=?", (key, time.time())
            )
            try:
                self.db.execute(
                    "INSERT INTO jobs VALUES(?,?,?)", (key, token, time.time() + 30)
                )
            except sqlite3.IntegrityError:
                raise ValueError("This workspace job is already running") from None
        stop = threading.Event()

        def heartbeat():
            db = sqlite3.connect(self.dbpath, isolation_level=None)
            try:
                while not stop.wait(5):
                    if not db.execute(
                        "UPDATE jobs SET expires=? WHERE key=? AND token=? AND expires>?",
                        (time.time() + 30, key, token, time.time()),
                    ).rowcount:
                        break
            finally:
                db.close()

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            yield token
        finally:
            stop.set()
            thread.join()
            self.db.execute("DELETE FROM jobs WHERE key=? AND token=?", (key, token))

    def fence(self, key, token):
        if not self.db.execute(
            "SELECT 1 FROM jobs WHERE key=? AND token=? AND expires>?",
            (key, token, time.time()),
        ).fetchone():
            raise ValueError("Job lease expired")
