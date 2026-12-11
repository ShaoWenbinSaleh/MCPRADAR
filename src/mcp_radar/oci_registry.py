"""Read-only OCI Distribution v2 fetcher; verifies each referenced descriptor."""

import hashlib
import io
import json
import re
import tarfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urljoin, urlsplit
from urllib.request import Request, build_opener, parse_http_list, parse_keqv_list

from .npm import _NoRedirect

MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
MAX_MANIFEST = 4 << 20
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


def normalize_reference(ref):
    """Expand Docker Hub short names the way docker and skopeo resolve them.

    ``mcp/fetch:latest`` -> ``docker.io/mcp/fetch:latest`` and ``node:20`` ->
    ``docker.io/library/node:20``. A first component containing ``.`` or ``:``,
    or ``localhost``, already names a registry host and is left unchanged.
    """
    first, sep, rest = ref.partition("/")
    if sep and first in {"docker.io", "index.docker.io"}:
        if "/" not in rest.partition("@")[0]:
            return first + "/library/" + rest
        return ref
    if sep and ("." in first or ":" in first or first == "localhost"):
        return ref
    return "docker.io/" + (ref if sep else "library/" + ref)


def _public_challenge(value, host, repository):
    kind, _, raw = value.partition(" ")
    if kind.lower() != "bearer":
        raise ValueError("Expected an anonymous bearer registry challenge")
    params = parse_keqv_list(parse_http_list(raw))
    realm = urlsplit(params.get("realm", ""))
    auth_hosts = {host}
    if host == "registry-1.docker.io":
        auth_hosts.add("auth.docker.io")
    if (
        realm.scheme != "https"
        or realm.netloc not in auth_hosts
        or realm.query
        or realm.fragment
        or not realm.path
    ):
        raise ValueError("Untrusted registry authorization realm")
    query = {"scope": f"repository:{repository}:pull"}
    if "service" in params:
        query["service"] = params["service"]
    return realm.geturl() + "?" + urlencode(query)


def _permitted_blob_redirect(origin, new):
    if (
        new.scheme != "https"
        or new.username
        or new.password
        or new.fragment
        or new.port not in (None, 443)
    ):
        return False
    if new.netloc == origin:
        return True
    known = {
        "ghcr.io": {"pkg-containers.githubusercontent.com"},
        "registry-1.docker.io": {
            "production.cloudflare.docker.com",
            "production.cloudfront.docker.com",
        },
    }
    if new.hostname in known.get(origin, set()):
        return True
    return (
        origin == "registry-1.docker.io"
        and new.hostname is not None
        and new.hostname.startswith("docker-images-prod.")
        and new.hostname.endswith(".r2.cloudflarestorage.com")
    )


class Registry:
    def __init__(self, host, repository, byte_limit):
        self.host = host
        self.repository = repository
        self.token = None
        self.remaining = byte_limit
        self.deadline = time.monotonic() + 180
        self.opener = build_opener(_NoRedirect())

    def _open(self, url, headers):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise ValueError("OCI download deadline expired")
        return self.opener.open(Request(url, headers=headers), timeout=min(20, seconds))

    def fetch(self, route, reference, dest, limit):
        url = f"https://{self.host}/v2/{self.repository}/{route}/{quote(reference, safe=':')}"
        headers = {
            "User-Agent": "mcp-radar",
            "Accept": ",".join(MANIFEST_TYPES) if route == "manifests" else "*/*",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        for _ in range(4):
            try:
                response = self._open(url, headers)
                break
            except HTTPError as error:
                error.close()
                if (
                    error.code == 401
                    and "Authorization" not in headers
                    and urlsplit(url).netloc == self.host
                ):
                    realm = _public_challenge(
                        error.headers.get("WWW-Authenticate", ""),
                        self.host,
                        self.repository,
                    )
                    with self._open(realm, {"User-Agent": "mcp-radar"}) as res:
                        payload = res.read((64 << 10) + 1)
                    if len(payload) > 64 << 10:
                        raise ValueError("Oversized registry authentication reply")
                    token = json.loads(payload).get("token")
                    if not isinstance(token, str) or not re.fullmatch(
                        r"[!-~]{1,32768}", token
                    ):
                        raise ValueError("Invalid public-registry token")
                    self.token = token
                    headers["Authorization"] = "Bearer " + token
                elif route == "blobs" and error.code in (301, 302, 303, 307, 308):
                    target = urlsplit(urljoin(url, error.headers.get("Location", "")))
                    if not _permitted_blob_redirect(self.host, target):
                        raise ValueError("Untrusted registry blob redirect")
                    url = target.geturl()
                    if target.netloc != self.host:
                        headers.pop("Authorization", None)
                else:
                    raise ValueError(
                        f"Registry {route} request returned HTTP {error.code}"
                    ) from None
        else:
            raise ValueError("Too many registry redirects or challenges")
        digest = hashlib.sha256()
        size = 0
        with response:
            while block := response.read1(65536):
                size += len(block)
                self.remaining -= len(block)
                if (
                    size > limit
                    or self.remaining < 0
                    or time.monotonic() > self.deadline
                ):
                    raise ValueError("OCI download crossed resource limit")
                dest.write(block)
                digest.update(block)
        return "sha256:" + digest.hexdigest(), size


def fetch_oci(target, output, temp, limit):
    ref, selector, platforms = target.partition("#platform=")
    wanted = set(platforms.split(",")) if selector else set()
    if len(wanted) > 16 or any(
        not re.fullmatch(r"[a-z0-9]+/[a-z0-9_]+(?:/v[0-9]+)?", p) for p in wanted
    ):
        raise ValueError("Invalid OCI platform selector")
    host, _, spec = normalize_reference(ref).partition("/")
    if not re.fullmatch(r"[a-z0-9.-]+(?::[0-9]{1,5})?", host):
        raise ValueError("Invalid OCI registry host")
    if host in {"docker.io", "index.docker.io"}:
        host = "registry-1.docker.io"
    name, sep, digest = spec.partition("@")
    if sep and not DIGEST.fullmatch(digest):
        raise ValueError("Invalid OCI digest")
    repository, sep, tag = name.partition(":")
    if not re.fullmatch(
        r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*", repository
    ):
        raise ValueError("Invalid OCI repository")
    if sep and not re.fullmatch(r"[\w][\w.-]{0,127}", tag):
        raise ValueError("Invalid OCI tag")
    client = Registry(host, repository, limit)
    buf = io.BytesIO()
    root, root_size = client.fetch(
        "manifests", digest or tag or "latest", buf, MAX_MANIFEST
    )
    if digest and root != digest:
        raise ValueError("Root manifest digest mismatch")
    doc = json.loads(buf.getvalue())
    pending = []
    selected = []
    excluded = 0
    matched = set()

    def select(descriptor):
        nonlocal excluded
        platform = descriptor.get("platform", {})
        os_arch = platform.get("os", "") + "/" + platform.get("architecture", "")
        variant = platform.get("variant")
        full = os_arch + ("/" + variant if variant else "")
        if (
            descriptor.get("annotations", {}).get("vnd.docker.reference.type")
            == "attestation-manifest"
            or os_arch == "unknown/unknown"
            or (wanted and not ({os_arch, full} & wanted))
        ):
            excluded += 1
            return
        matched.update({os_arch, full} & wanted)
        selected.append(descriptor)
        pending.append(("manifests", descriptor))

    root_descriptor = {
        "mediaType": doc.get("mediaType", MANIFEST_TYPES[1]),
        "size": root_size,
        "digest": root,
    }
    cached = {root: buf.getvalue()}
    if "manifests" in doc:
        for descriptor in doc["manifests"]:
            select(descriptor)
        if wanted - matched:
            raise ValueError("Requested platform missing from image index")
    else:
        if wanted:
            raise ValueError("Platform filter requires an image index")
        selected.append(root_descriptor)
        pending.append(("manifests", root_descriptor))
    if not selected or len(selected) > 64:
        raise ValueError("No runnable platforms or too many manifest descriptors")
    seen = set()
    with tarfile.open(output, "w") as archive:

        def add_bytes(name, value):
            entry = tarfile.TarInfo(name)
            entry.size = len(value)
            archive.addfile(entry, io.BytesIO(value))

        layout = {
            "schemaVersion": 2,
            "mediaType": MANIFEST_TYPES[0],
            "manifests": selected,
        }
        add_bytes("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        add_bytes("index.json", json.dumps(layout, separators=(",", ":")).encode())
        while pending:
            if len(seen) + len(pending) > 4096:
                raise ValueError("Too many OCI descriptors")
            route, descriptor = pending.pop()
            ref, size = descriptor.get("digest"), descriptor.get("size")
            if (
                type(size) is not int
                or not 0 <= size <= limit
                or not isinstance(ref, str)
                or not DIGEST.fullmatch(ref)
            ):
                raise ValueError("Invalid OCI descriptor")
            if ref in seen:
                continue
            seen.add(ref)
            body = temp / "download"
            with body.open("w+b") as f:
                if ref in cached:
                    f.write(cached[ref])
                    actual, length = ref, len(cached[ref])
                else:
                    actual, length = client.fetch(
                        route,
                        ref,
                        f,
                        min(size, MAX_MANIFEST) if route == "manifests" else size,
                    )
                if length != size or ref != actual:
                    raise ValueError("OCI descriptor size or digest mismatch")
                f.seek(0)
                if route == "manifests":
                    manifest = json.load(f)
                    if "manifests" in manifest:
                        raise ValueError(
                            "Nested OCI index requires an explicit child digest"
                        )
                    layers = manifest.get("layers")
                    if (
                        not isinstance(layers, list)
                        or len(layers) > 64
                        or not isinstance(manifest.get("config"), dict)
                    ):
                        raise ValueError("Invalid OCI image manifest")
                    pending.extend(("blobs", d) for d in [manifest["config"], *layers])
                    f.seek(0)
                member = tarfile.TarInfo("blobs/sha256/" + ref[7:])
                member.size = size
                archive.addfile(member, f)
    if output.stat().st_size > limit:
        raise ValueError("OCI archive exceeds configured size limit")
    return {
        "name": host + "/" + repository,
        "immutableRef": root,
        "filename": "image.oci.tar",
        "excludedDescriptors": excluded,
        "selectedManifests": [d["digest"] for d in selected],
        "platformFilter": sorted(wanted),
        "acquisition": "distribution-v2",
    }
