"""Take a consistent SQLite snapshot and copy only the immutable blobs it references."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

from .workspace import Workspace, canonical, now


def copy_workspace(source, destination, *, restore=False):
    destination = Path(destination).resolve()
    if destination.exists() or destination.is_relative_to(source.root):
        raise ValueError("Choose a new destination outside the source workspace")
    if not destination.parent.is_dir():
        raise ValueError("Destination parent must exist")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        staged = Workspace(Path(temp) / "snapshot", create=True)
        try:
            # Compare the consistent snapshot with a freshly initialized workspace.
            # Opening the source for migration here could silently recreate lost tables.
            def columns():
                return set(staged.db.execute(
                    "SELECT m.name, c.name FROM sqlite_master m, pragma_table_info(m.name) c "
                    "WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%'"
                ))

            required_columns = columns()
            source.db.backup(staged.db)
            if not required_columns.issubset(columns()):
                raise ValueError("Workspace snapshot is missing required tables or columns")
            if staged.db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise ValueError("Invalid database snapshot")
            blobs = set()
            for (data,) in staged.db.execute("SELECT data FROM sources"):
                src = json.loads(data)
                blobs.update(
                    v
                    for v in (src["digest"], src["metadata"].get("provenanceRef"))
                    if v
                )
            for digest in sorted(blobs):
                if not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("Invalid stored blob reference")
                origin = source.blobs / digest
                if origin.is_symlink() or not origin.is_file():
                    raise ValueError("Referenced blob is missing")
                duplicate = staged.blobs / digest
                shutil.copyfile(origin, duplicate)
                duplicate.chmod(0o600)
                with duplicate.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                        raise ValueError("Backup blob checksum mismatch")
            with staged.transaction():
                staged.db.execute("DELETE FROM jobs")
                # A portable copy can be opened directly as a workspace. Ensure
                # copying it can never duplicate an execution authorization.
                for gid, data in staged.db.execute(
                    "SELECT id,data FROM grants"
                ).fetchall():
                    grant = json.loads(data)
                    if not grant["revoked"]:
                        grant.update(revoked=True, invalidatedOnCopy=True)
                        staged.db.execute(
                            "UPDATE grants SET data=? WHERE id=?",
                            (canonical(grant), gid),
                        )
                staged.event("restore" if restore else "backup", {"createdAt": now()})
            count = staged.db.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            staged.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            staged.db.close()
        os.rename(staged.root, destination)
    return {
        "destination": str(destination),
        "blobs": len(blobs),
        "reportRevisions": count,
    }
