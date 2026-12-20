"""Acquire fixed Git, PyPI or OCI artifacts without executing package contents."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

BLOB_LIMIT = 512 << 20
PYPI_LIMIT = 32 << 20
OCI_LIMIT = 2 << 30


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _http(url, host, output, limit):
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc != host or parts.query or parts.fragment:
        raise ValueError("Unexpected registry URL")
    total = 0
    digest = hashlib.sha256()
    with build_opener(_NoRedirect()).open(
        Request(url, headers={"User-Agent": "mcp-radar"}), timeout=20
    ) as response:
        while chunk := response.read(64 << 10):
            total += len(chunk)
            if total > limit:
                raise ValueError("Registry response exceeds configured limit")
            digest.update(chunk)
            output.write(chunk)
    return digest.hexdigest()


def _pypi(target, output):
    match = re.fullmatch(
        r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:==([A-Za-z0-9.+!-]+))?(?:#([\w.-]+))?", target
    )
    if not match:
        raise ValueError("Expected distribution[==version][#filename]")
    name, requested, filename = match.groups()
    name = re.sub(r"[-_.]+", "-", name).lower()
    release = f"/{quote(requested)}" if requested else ""
    info = io.BytesIO()
    _http(
        f"https://pypi.org/pypi/{quote(name)}{release}/json", "pypi.org", info, 8 << 20
    )
    try:
        data = json.loads(info.getvalue())
    except (ValueError, RecursionError):
        raise ValueError("Invalid PyPI release metadata") from None
    if (not isinstance(data, dict) or not isinstance(data.get("info"), dict)
            or not isinstance(data.get("urls"), list) or not data["urls"]):
        raise ValueError("Invalid PyPI release metadata")
    package = data["info"]
    if (not isinstance(package.get("name"), str)
            or re.sub(r"[-_.]+", "-", package["name"]).lower() != name):
        raise ValueError("Unexpected PyPI package identity")
    version = package.get("version")
    if (
        not isinstance(version, str)
        or not version
        or (requested and requested != version)
    ):
        raise ValueError("Unexpected PyPI release version")
    candidates = []
    for file in data["urls"]:
        if (not isinstance(file, dict) or not isinstance(file.get("filename"), str)
                or not file["filename"]):
            raise ValueError("Invalid PyPI distribution metadata")
        label = file["filename"]
        if (
            not file.get("yanked")
            and re.fullmatch(r"[\w.-]+", label)
            and file.get("packagetype") in ("sdist", "bdist_wheel")
            and (filename is None or label == filename)
        ):
            candidates.append(file)
    # Prefer a universal wheel, then an sdist. Ambiguous choices need a filename.
    universal = [f for f in candidates if f["packagetype"] == "bdist_wheel"
                 and f["filename"].endswith("-none-any.whl")]
    sdists = [f for f in candidates if f["packagetype"] == "sdist"]
    choices = candidates if filename else universal or sdists or candidates
    if len(choices) != 1:
        raise ValueError(
            "PyPI file selection ambiguous or unavailable; specify #filename"
        )
    chosen = choices[0]
    if (not isinstance(chosen.get("url"), str) or not isinstance(chosen.get("digests"), dict)
            or not isinstance(chosen["digests"].get("sha256"), str)
            or not re.fullmatch("[0-9a-f]{64}", chosen["digests"]["sha256"])):
        raise ValueError("Invalid PyPI distribution metadata")
    with output.open("wb") as dest:
        digest = _http(chosen["url"], "files.pythonhosted.org", dest, PYPI_LIMIT)
    if digest != chosen["digests"]["sha256"]:
        raise ValueError("PyPI digest mismatch")
    return {
        "name": name,
        "version": version,
        "immutableRef": "sha256:" + digest,
        "filename": chosen["filename"],
    }


def _run(args, cwd=None, limit=8 << 20):
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "LC_ALL": "C",
        "HOME": str(cwd or Path.cwd()),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/usr/bin/false",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    with tempfile.TemporaryFile() as buf:
        try:
            proc = subprocess.run(
                args,
                cwd=cwd,
                env=env,
                timeout=120,
                stdin=subprocess.DEVNULL,
                stdout=buf,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except FileNotFoundError:
            raise ValueError(f"Acquisition helper unavailable: {args[0]}") from None
        except subprocess.TimeoutExpired:
            raise ValueError(f"{args[0]} acquisition timed out") from None
        if proc.returncode:
            raise ValueError(f"{args[0]} could not retrieve the selected source")
        if buf.tell() > limit:
            raise ValueError("Acquisition helper output exceeds limit")
        buf.seek(0)
        return buf.read()


def _git(target, output, temp):
    source, sep, rev = target.partition("#")
    rev = rev if sep else "HEAD"
    if not re.fullmatch(r"[A-Za-z0-9][\w./-]{0,254}", rev) or ".." in rev:
        raise ValueError("Invalid Git revision")
    local = Path(source).is_dir() if "://" not in source else False
    if local:
        url = str(Path(source).resolve())
        protocol = "file"
        identity = Path(source).resolve().name
    else:
        parts = urlsplit(source)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            raise ValueError("Expected HTTPS Git URL or local repository")
        url = source
        identity = source
        protocol = "https"
    repo = temp / "repo"
    _run(
        ["git", "-c", "init.templateDir=", "init", "--bare", "--quiet", str(repo)],
        cwd=temp,
    )
    base = [
        "git",
        "--git-dir",
        str(repo),
        "-c",
        "protocol.allow=never",
        "-c",
        f"protocol.{protocol}.allow=always",
        "-c",
        "core.hooksPath=" + os.devnull,
        "-c",
        "http.followRedirects=false",
    ]
    _run(
        base
        + [
            "fetch",
            "--depth=1",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            url,
            rev,
        ],
        cwd=temp,
    )
    commit = (
        _run(base + ["rev-parse", "--verify", "FETCH_HEAD^{commit}"], cwd=temp)
        .decode()
        .strip()
    )
    if not re.fullmatch("[0-9a-f]{40,64}", commit):
        raise ValueError("Unexpected Git commit identity")
    listing = _run(base + ["ls-tree", "-rzl", commit], cwd=temp)
    entries = [e for e in listing.split(b"\0") if e]
    if len(entries) > 10000:
        raise ValueError("Repository exceeds member limit")
    total = 0
    omitted = []
    submodules = []
    with (
        output.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|") as archive,
    ):
        for entry in entries:
            fields, path = entry.split(b"\t", 1)
            mode, kind, oid, size = fields.split()
            path = path.decode("utf-8")
            if any(x in {"", ".", ".."} for x in path.split("/")) or "\\" in path:
                raise ValueError("Unrepresentable Git path")
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                omitted.append(path)
                if mode == b"160000" and kind == b"commit":
                    submodules.append(
                        {
                            "member": path,
                            "commit": oid.decode("ascii"),
                            "state": "not_acquired",
                        }
                    )
                continue
            total += int(size)
            if total > BLOB_LIMIT:
                raise ValueError("Git snapshot exceeds byte budget")
            contents = _run(
                base + ["cat-file", "blob", oid.decode()], cwd=temp, limit=int(size)
            )
            if len(contents) != int(size):
                raise ValueError("Git object size mismatch")
            info = tarfile.TarInfo(path)
            info.size = len(contents)
            info.mode = int(mode, 8) & 0o777
            archive.addfile(info, io.BytesIO(contents))
    return {
        "name": identity,
        "immutableRef": commit,
        "filename": "source.tar.gz",
        "omittedLinksAndSubmodules": omitted,
        "submoduleReferences": submodules,
    }


def _oci(target, output, temp):
    if "#platform=" in target or not shutil.which("skopeo"):
        from .oci_registry import fetch_oci

        return fetch_oci(target, output, temp, OCI_LIMIT)
    from .oci_registry import normalize_reference

    target = normalize_reference(target)
    if not re.fullmatch(
        r"[a-z0-9.-]+(?::[0-9]+)?/[a-z0-9._/-]+(?::[A-Za-z0-9_.-]+)?(?:@sha256:[0-9a-f]{64})?",
        target,
    ):
        raise ValueError("Expected registry/repository[:tag|@sha256:digest]")
    manifest = _run(["skopeo", "inspect", "--raw", "docker://" + target], cwd=temp)
    digest = "sha256:" + hashlib.sha256(manifest).hexdigest()
    repository = target.partition("@")[0]
    prefix, _, tail = repository.rpartition("/")
    repository = prefix + "/" + tail.partition(":")[0]
    if "@" in target and target.partition("@")[2] != digest:
        raise ValueError("OCI registry manifest digest mismatch")
    pinned = repository + "@" + digest
    _run(
        ["skopeo", "copy", "--all", "docker://" + pinned, "oci-archive:" + str(output)],
        cwd=temp,
    )
    if output.stat().st_size > OCI_LIMIT:
        raise ValueError("OCI archive exceeds byte budget")
    return {"name": repository, "immutableRef": digest, "filename": "image.oci.tar"}


def acquire(kind: str, target: str, destination: Path) -> dict:
    """Write validated fixed input atomically. Existing destination survives failures."""
    destination = Path(destination).absolute()
    if kind not in {"git", "pypi", "oci"}:
        raise ValueError("Unsupported remote source kind")
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        temp = Path(tmp)
        output = temp / "artifact"
        if kind == "git":
            metadata = _git(target, output, temp)
        elif kind == "pypi":
            metadata = _pypi(target, output)
        else:
            metadata = _oci(target, output, temp)
        with output.open("rb") as stream:
            metadata["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
        os.chmod(output, 0o600)
        os.replace(output, destination)
    return {**metadata, "kind": kind}
