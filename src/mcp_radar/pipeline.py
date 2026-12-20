"""Ingest separately from inspection: every saved static scan reads immutable local bytes."""

import gzip
import hashlib
import json
import os
import re
import stat
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from . import provenance
from .acquisition import acquire
from .build_identity import scanner_digest
from .compare import name_collisions, object_inventory
from .config import audit_config, refresh_config_receipts
from .isolation import inspect_file
from .npm import _SPEC, _verify_sri, fetch_release
from .remote import _endpoint
from .report import first_report
from .workspace import canonical, stable_id

KINDS = ("git", "npm", "pypi", "oci", "extension", "binary", "endpoint", "config")
LIMITS = {
    "oci": 2 << 30,
    "git": 512 << 20,
    "binary": 512 << 20,
    "extension": 256 << 20,
    "npm": 32 << 20,
    "pypi": 128 << 20,
    "config": 4 << 20,
}


class NpmAcquisitionError(ValueError):
    def __init__(self, stage, reason):
        self.stage = stage
        super().__init__(reason)


def directory_snapshot(directory, destination, kind, *, workspace, asar=None):
    """Deterministic, bounded snapshot of an unversioned source or OCI layout."""
    if directory.resolve().is_relative_to(workspace.resolve()):
        raise ValueError("Workspace contents cannot be ingested as a source directory")
    if directory.is_symlink():
        raise ValueError("A snapshot directory may not be a symlink")
    total = count = 0
    omitted = []

    def failed(exc):
        raise exc

    def member_name(path):
        name = path.relative_to(directory).as_posix()
        return "app.asar.unpacked/" + name if asar else name

    def omit(path):
        if count + len(omitted) >= 10000:
            raise ValueError("Directory exceeds entry budget")
        omitted.append(member_name(path))

    def add_file(archive, path, name):
        nonlocal total, count
        count += 1
        if count + len(omitted) > 10000:
            raise ValueError("Directory exceeds entry budget")
        flags = (
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(os.open(path, flags), "rb") as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("Non-regular directory entry")
            total += before.st_size
            if total > LIMITS[kind]:
                raise ValueError("Directory exceeds byte budget")
            info = tarfile.TarInfo(name)
            info.size = before.st_size
            info.mode = before.st_mode & 0o777
            archive.addfile(info, f)
            if os.fstat(f.fileno()).st_mtime_ns != before.st_mtime_ns:
                raise ValueError("Directory changed during snapshot")

    with (
        destination.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|") as archive,
    ):
        if asar:
            add_file(archive, asar, "app.asar")
        excluded = {".git", ".venv", "__pycache__", ".mcp-radar"}
        if not asar:
            excluded.add("node_modules")
        for base, dirs, files in os.walk(directory, onerror=failed):
            descend = []
            for d in sorted(dirs):
                path = Path(base, d)
                if d in excluded:
                    continue
                if path.is_symlink() or d == ".env" or d.startswith(".env."):
                    omit(path)
                elif path.resolve() != workspace.resolve() and not (path / "radar.sqlite3").is_file():
                    descend.append(d)
            dirs[:] = descend
            for filename in sorted(files):
                path = Path(base, filename)
                if (
                    path.is_symlink()
                    or filename == ".env"
                    or filename.startswith(".env.")
                ):
                    omit(path)
                    continue
                add_file(archive, path, member_name(path))
    return {
        "name": asar.name if asar else directory.name,
        "filename": "snapshot.asarset" if asar else "snapshot.tar.gz",
        "omittedMembers": omitted,
    }


def ingest(ws, kind, value, subject=None, **config_options):
    auto_subject = subject is None
    if kind not in KINDS:
        raise ValueError("Unknown input kind")
    if kind != "config" and any(v is not None for v in config_options.values()):
        raise ValueError("Client configuration options require a config input")
    if kind == "endpoint":
        url = _endpoint(value)
        if urlsplit(value).query:
            raise ValueError(
                "Persist only credential-free endpoints without a query string"
            )
        return ws.put_source(kind, subject or url, {"url": url})

    with tempfile.TemporaryDirectory(dir=ws.root) as temp:
        destination = Path(temp) / "payload"
        local = Path(value)
        is_local = "://" not in value and local.exists()
        if is_local and local.is_symlink():
            raise ValueError("Symlink inputs are not supported")
        if kind == "config":
            projection = audit_config(
                local, **{k: v for k, v in config_options.items() if v}
            )
            destination.write_text(canonical(projection))
            metadata = {"filename": "deployment.json", "inspectorDigest": scanner_digest()}
        elif kind == "git" and (
            not is_local or local.is_dir() and (local / ".git").exists()
        ):
            metadata = acquire(kind, value, destination)
        elif is_local and local.is_dir() and kind in ("git", "oci"):
            metadata = directory_snapshot(local, destination, kind, workspace=ws.root)
        elif (
            kind == "extension"
            and is_local
            and local.is_file()
            and local.suffix.lower() == ".asar"
            and Path(str(local) + ".unpacked").is_dir()
        ):
            metadata = directory_snapshot(
                Path(str(local) + ".unpacked"),
                destination,
                kind,
                workspace=ws.root,
                asar=local,
            )
        elif is_local and local.is_file():
            metadata = {"filename": local.name}
            destination = local
        elif kind == "npm" and not is_local:
            if len(value) > 300 or not _SPEC.fullmatch(value):
                raise ValueError(
                    "Expected an npm package name, exact version or local tarball"
                )
            try:
                data, name, version, release = fetch_release(value, with_metadata=True)
            except (OSError, ValueError) as exc:
                # Only our own fixed size-budget message is specific enough to pass on.
                oversized = type(exc) is ValueError and str(exc) == (
                    "Registry response exceeds the configured size limit"
                )
                raise NpmAcquisitionError(
                    "acquisition",
                    "Registry release exceeds the download size limit; audit a local tarball instead"
                    if oversized
                    else "Registry release could not be retrieved or validated",
                ) from exc
            dist = release["dist"]
            try:
                integrity = _verify_sri(data, dist.get("integrity"))
            except ValueError as exc:
                raise NpmAcquisitionError(
                    "package_integrity", "Release integrity check failed"
                ) from exc
            destination.write_bytes(data)
            metadata = {
                "name": name,
                "version": version,
                "filename": "package.tgz",
                "integrityAlgorithm": integrity,
                "integrity": dist["integrity"],
                "provenanceMaterial": provenance.capture(release),
            }
        elif kind in ("oci", "pypi") and not is_local:
            metadata = acquire(kind, value, destination)
        else:
            raise ValueError(
                "Input must be a regular file or supported source reference"
            )
        metadata["automaticSubject"] = auto_subject
        material = metadata.pop("provenanceMaterial", None)
        if material is not None:
            proof_file = Path(temp) / "provenance.json"
            proof_file.write_text(canonical(material), encoding="utf-8")
            metadata["provenanceRef"] = ws.blob(proof_file, 64 << 20)
        filename = metadata["filename"]
        if Path(filename).name != filename or filename in ("", ".", ".."):
            raise ValueError("Invalid artifact filename")
        digest = ws.blob(destination, LIMITS[kind])
        metadata.setdefault("immutableRef", "sha256:" + digest)
        if subject is None:
            subject = (
                kind
                + ":"
                + str(metadata.get("name") or (local.name if is_local else value))
            )
        if kind == "pypi":
            # The release project can publish wheels and source distributions with
            # different native members, build hooks and entry points.
            suffix = filename.lower()
            family = (
                "wheel"
                if suffix.endswith(".whl")
                else "sdist"
                if suffix.endswith((".tar.gz", ".tgz", ".tar.bz2", ".zip", ".tar.xz"))
                else "unknown"
            )
            metadata.update(projectId=subject, distributionFamily=family)
            subject = canonical([subject, family])
        return ws.put_source(kind, subject, metadata, digest)


def inspect_source(ws, src):
    kind, meta = src["kind"], src["metadata"]
    if kind == "endpoint":
        raise ValueError("Use observe to collect endpoint metadata")
    blob = ws.blobs / src["digest"]
    with blob.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != src["digest"]:
            raise ValueError("Stored artifact failed digest verification")
    if kind == "config":
        report = json.loads(blob.read_bytes())
        report["inspectorDigest"] = meta.get("inspectorDigest")
        return refresh_config_receipts(report)
    with tempfile.TemporaryDirectory(dir=ws.root) as temp:
        filename = meta["filename"]
        if kind == "npm" and not filename.endswith((".tgz", ".tar.gz")):
            filename = "package.tgz"
        named = Path(temp) / filename
        os.link(blob, named)
        result = inspect_file(kind, named)
    for field in (
        "selectedManifests",
        "platformFilter",
        "excludedDescriptors",
        "omittedMembers",
        "omittedLinksAndSubmodules",
        "submoduleReferences",
    ):
        if field in meta:
            result["details"][field] = meta[field]
    if meta.get("omittedMembers") or meta.get("omittedLinksAndSubmodules"):
        result["coverage"]["snapshot"] = "partial"
    if meta.get("integrityAlgorithm"):
        if any(result["source"].get(k) != meta[k] for k in ("name", "version")):
            result["coverage"]["package_integrity"] = "failed"
            result["details"]["error"] = (
                "Package manifest and registry release identities differ"
            )
        else:
            result["coverage"]["package_integrity"] = "complete"
            result["details"]["integrity"] = meta["integrityAlgorithm"]
    if kind == "npm":
        material = {}
        if proof_ref := meta.get("provenanceRef"):
            proof_bytes = (ws.blobs / proof_ref).read_bytes()
            if hashlib.sha256(proof_bytes).hexdigest() != proof_ref:
                raise ValueError("Stored proof material failed digest verification")
            material = json.loads(proof_bytes)
        proof = provenance.verify(
            material, blob, meta.get("name", ""), meta.get("version", "")
        )
        result["details"]["provenance"] = proof
        if proof["status"] == "verified":
            result["details"]["limitations"] = [
                text.replace(
                    "Publisher provenance and runtime behavior were not verified.",
                    "Runtime behavior was not observed.",
                )
                for text in result["details"].get("limitations", [])
            ]
        result["coverage"]["provenance"] = {
            "verified": "complete",
            "absent": "not_applicable",
            "invalid": "failed",
            "unavailable": "not_run",
        }[proof["status"]]
        if proof["status"] == "invalid" or proof.get("repositoryMatch") == "mismatch":
            result["findings"].append(
                {
                    "title": "Release provenance requires review",
                    "severity": "high",
                    "evidence": {
                        "layer": "declaration",
                        "digest": src["digest"],
                        "verification": proof["status"],
                        "reason": proof.get("reason"),
                    },
                }
            )
    return result


def build_scan(ws, src, raw):
    kind, subject = src["kind"], src["subjectId"]
    observation_kind = raw["source"].get("kind")
    doc = first_report(
        raw,
        "url"
        if kind == "endpoint"
        else "runtime"
        if observation_kind == "runtime"
        else kind,
    )
    details = doc["details"]
    if src["metadata"].get("automaticSubject") and kind in ("npm", "pypi", "extension"):
        name = raw["source"].get("name")
        if isinstance(name, str) and name:
            subject = kind + ":" + name
    if kind == "pypi":
        project = src["metadata"].get("projectId", src["subjectId"])
        if src["metadata"].get("automaticSubject") and isinstance(
            raw["source"].get("name"), str
        ):
            project = "pypi:" + re.sub(r"[-_.]+", "-", raw["source"]["name"]).lower()
        family = raw["source"].get("format") or src["metadata"].get(
            "distributionFamily", "unknown"
        )
        doc["projectId"] = project
        subject = canonical([project, family])
    doc.update(
        sourceId=src["sourceId"],
        sourceKind=kind,
        subjectId=subject,
        immutableRef=src["metadata"].get("immutableRef"),
    )
    if kind == "oci" and "name" in src["metadata"]:
        doc["source"]["name"] = src["metadata"]["name"]
    meta = src["metadata"]
    if kind == "npm" and meta.get("integrityAlgorithm"):
        doc["source"]["registryReleaseVerified"] = (
            doc["coverage"].get("package_integrity") == "complete"
        )
    if kind == "pypi" and meta.get("kind") == "pypi":
        name = re.sub(r"[-_.]+", "-", str(raw["source"].get("name", ""))).lower()
        verified = (
            meta.get("sha256") == src["digest"]
            and name == meta.get("name")
            and raw["source"].get("version") == meta.get("version")
        )
        doc["source"]["registryReleaseVerified"] = verified
        if not verified:
            doc["coverage"]["registry_release_identity"] = "failed"
            doc["action"] = "review_current"
    ctx = {
        k: v
        for k, v in raw["source"].items()
        if k in ("format", "arch", "platform", "transport", "guestOS")
    }
    ctx.update(
        {
            k: details[k]
            for k in ("protocolVersion", "identityScope", "profile", "mode")
            if k in details
        }
    )
    if kind == "pypi":
        ctx["format"] = raw["source"].get("format", "unknown")
        if ctx["format"] == "wheel":
            filename = src["metadata"]["filename"]
            ctx["platform"] = (
                filename[:-4].split("-")[-1]
                if filename.endswith(".whl") and "-" in filename
                else "unknown"
            )
    if kind == "binary" and observation_kind != "runtime":
        ctx["arch"] = canonical(details.get("architectures", ctx.get("arch")))
    if kind == "oci":
        ctx["platform"] = sorted(
            tuple(p.get(k) or "" for k in ("os", "arch", "variant"))
            for p in details.get("platforms", [])
        )
    doc["context"] = ctx
    service_subject = stable_id(subject, kind)
    entries = details.get("entrypoints", [])
    if isinstance(entries, dict):
        entries = [
            {"label": name, "member": target} for name, target in entries.items()
        ]
    bins = {
        e["label"]: e.get("member")
        for e in entries
        if isinstance(e, dict)
        and isinstance(e.get("label"), str)
        and e["label"] != "(main)"
    }
    anchors = {name: canonical(["bin", name]) for name in bins} or {"": "singleton"}
    bindings = {}
    previous = ws.db.execute(
        "SELECT DISTINCT key FROM services WHERE subject=?", (service_subject,)
    ).fetchall()
    for name, anchor in anchors.items():
        prior = ws.db.execute(
            "SELECT key FROM services WHERE subject=? AND anchor=?",
            (service_subject, anchor),
        ).fetchone()
        if prior:
            key = prior[0]
        else:
            key = (
                previous[0][0]
                if len(previous) == len(anchors) == 1
                else stable_id("svc/v1", service_subject, anchor)
            )
            ws.db.execute(
                "INSERT INTO services VALUES(?,?,?)", (service_subject, anchor, key)
            )
        bindings[name] = key
    key = (
        next(iter(bindings.values()))
        if len(set(bindings.values())) == 1
        else stable_id("svc/v1", service_subject, "unattributed")
    )
    doc["serviceKey"] = key
    doc["serviceBindings"] = bindings
    doc["inventory"] = object_inventory(doc, subject, key)
    if len(set(bindings.values())) > 1:
        for oid, items in list(doc["inventory"].items()):
            if items[0]["kind"] != "tools":
                continue
            del doc["inventory"][oid]
            for item in items:
                member = (
                    (item["evidence"] or {}).get("member")
                    if isinstance(item["evidence"], dict)
                    else None
                )
                candidates = [bindings[n] for n in bins if member and bins[n] == member]
                if len(set(candidates)) == 1:
                    item["serviceKey"] = candidates[0]
                    item["objectId"] = stable_id(
                        "obj/v1", subject, candidates[0], "tools", item["key"]
                    )
                else:
                    item["attribution"] = "ambiguous"
                doc["inventory"].setdefault(item["objectId"], []).append(item)
    doc["details"]["nameCollisions"] = name_collisions(doc["inventory"])
    if any(
        entry.get("attribution") == "ambiguous"
        for entries in doc["inventory"].values()
        for entry in entries
    ):
        doc["coverage"]["serviceAttribution"] = "partial"
        if doc["action"] not in ("review_current", "review_upgrade"):
            doc["action"] = "insufficient_evidence"
    doc["requiredChecks"] = sorted(set(doc["requiredChecks"]) |
                                   ({"registry_release_identity", "serviceAttribution"} & doc["coverage"].keys()))
    return doc
