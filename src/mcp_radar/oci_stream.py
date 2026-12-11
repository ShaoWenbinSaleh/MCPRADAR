"""Read fixed OCI layout tarballs and their layer streams without extracting files to disk."""

import gzip
import hashlib
import mmap
import os
import re
import stat
import struct
import tarfile
import zipfile
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

INPUT_LIMIT = 2 << 30
EXPANDED_LIMIT = 4 << 30
LAYER_LIMIT = 64
MEMBER_LIMIT = 5000
# Base images routinely carry tens of thousands of files (e.g. a Python runtime).
# Only selected bodies are retained (RETAIN_LIMIT), so the per-member cost is small.
OCI_LAYER_MEMBER_LIMIT = 100_000
RETAIN_LIMIT = 48 << 20
METADATA_LIMIT = 4 << 20
CHUNK = 1 << 20
_SOURCE = {
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".jsx",
    ".tsx",
    ".mts",
    ".cts",
    ".go",
    ".rs",
    ".swift",
    ".py",
    ".so",
    ".node",
    ".exe",
    ".dll",
    ".dylib",
    ".pyd",
}
_NAMES = {
    "package.json",
    "pyproject.toml",
    "go.mod",
    "cargo.toml",
    "package.swift",
    "setup.py",
    "pkg-info",
}


def check_zip_directory(data, max_entries=MEMBER_LIMIT):
    """Check the central directory before zipfile allocates an object per member."""
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    if end < 0 or end + 22 > len(data):
        raise ValueError("missing ZIP directory")
    disk, start_disk, count_disk, count, size, start, comment = struct.unpack_from(
        "<4H2IH", data, end + 4
    )
    if (
        disk
        or start_disk
        or count_disk != count
        or count > max_entries
        or size > 8 << 20
        or end + 22 + comment != len(data)
        or start + size != end
    ):
        raise ValueError("unsupported or excessive ZIP directory")
    offset = start
    actual = 0
    while offset < end:
        if offset + 46 > end or data[offset : offset + 4] != b"PK\x01\x02":
            raise ValueError("invalid ZIP directory record")
        name, extra, note = struct.unpack_from("<HHH", data, offset + 28)
        actual += 1
        offset += 46 + name + extra + note
        if actual > count or name > 4096 or offset > end:
            raise ValueError("excessive or inconsistent ZIP directory")
    if actual != count:
        raise ValueError("inconsistent ZIP member count")


class _SafeTarInfo(tarfile.TarInfo):
    def _proc_gnusparse_10(self, *args):
        raise ValueError("sparse tar members unsupported")

    def _proc_member(self, tar):
        if (
            self.type
            in {
                tarfile.XHDTYPE,
                tarfile.XGLTYPE,
                tarfile.GNUTYPE_LONGNAME,
                tarfile.GNUTYPE_LONGLINK,
            }
            and self.size > 1 << 20
        ):
            raise ValueError("oversize tar metadata")
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError("sparse OCI members unsupported")
        return super()._proc_member(tar)


def open_regular(path):
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("unsupported file type")
    return os.fdopen(fd, "rb")


def _name(value):
    p = PurePosixPath(value)
    if (
        not p.parts
        or p.is_absolute()
        or ".." in p.parts
        or "\\" in value
        or len(value) > 4096
        or any(ord(c) < 32 for c in value)
    ):
        raise ValueError("invalid OCI member name")
    return str(p)


class _LimitRead:
    def __init__(self, stream, limit, hasher=None):
        self.stream, self.limit, self.hash = stream, limit, hasher
        self.count = 0

    def read(self, n):
        block = self.stream.read(min(n, self.limit - self.count + 1))
        self.count += len(block)
        if self.count > self.limit:
            raise ValueError("archive byte budget exceeded")
        if self.hash:
            self.hash.update(block)
        return block


class _BudgetSeek:
    def __init__(self, stream):
        self.stream = stream

    def tell(self):
        return self.stream.tell()

    def seek(self, offset, whence=0):
        if whence == 1:
            offset += self.tell()
        elif whence != 0:
            raise ValueError("unsupported OCI container seek")
        if offset < 0 or offset > INPUT_LIMIT + (16 << 20):
            raise ValueError("OCI container exceeds byte budget")
        return self.stream.seek(offset)

    def read(self, n):
        if n < 0 or n > CHUNK * 4:
            raise ValueError("excessive OCI container read")
        if self.tell() + n > INPUT_LIMIT + (16 << 20):
            raise ValueError("OCI container exceeds byte budget")
        return self.stream.read(n)


@dataclass(slots=True)
class Member:
    size: int
    digest: str | None
    content: bytes | None
    prefix: bytes


class OCILayout:
    def __init__(self, path):
        self.path = path
        self.stack = ExitStack()
        self.expanded = 0
        self.layers = 0
        self.retained = 0

    def __enter__(self):
        try:
            self.files = {}
            if self.path.is_dir():
                hashed = hashlib.sha256()
                total = 0
                for root, dirs, names in os.walk(self.path):
                    dirs.sort()
                    for name in sorted(names):
                        p = Path(root) / name
                        key = _name(p.relative_to(self.path).as_posix())
                        if (
                            p.is_symlink()
                            or not p.is_file()
                            or len(self.files) >= MEMBER_LIMIT
                        ):
                            raise ValueError("invalid OCI directory")
                        size = p.stat().st_size
                        total += size
                        if total > INPUT_LIMIT:
                            raise ValueError("OCI input exceeds 2 GiB")
                        with open_regular(p) as f:
                            digest = hashlib.file_digest(f, "sha256").digest()
                        hashed.update(key.encode() + b"\0" + digest)
                        self.files[key] = p
                self.input_hash = hashed.hexdigest()
                return self
            fd = os.open(
                self.path,
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0),
            )
            raw = self.stack.enter_context(os.fdopen(fd, "rb"))
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > INPUT_LIMIT:
                raise ValueError("OCI input exceeds 2 GiB or is not regular")
            self.input_hash = hashlib.file_digest(raw, "sha256").hexdigest()
            raw.seek(0)
            magic = raw.read(2)
            raw.seek(0)
            if magic == b"PK":
                with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as mapped:
                    check_zip_directory(mapped)
                self.zip = self.stack.enter_context(zipfile.ZipFile(raw))
                total = 0
                for item in self.zip.infolist():
                    if item.is_dir():
                        continue
                    name = _name(item.filename)
                    total += item.file_size
                    if (
                        name in self.files
                        or stat.S_ISLNK(item.external_attr >> 16)
                        or total > INPUT_LIMIT
                    ):
                        raise ValueError("OCI ZIP layout contains invalid members")
                    self.files[name] = item
                return self
            stream = (
                self.stack.enter_context(gzip.GzipFile(fileobj=raw))
                if magic == b"\x1f\x8b"
                else raw
            )
            self.tar = self.stack.enter_context(
                tarfile.open(
                    fileobj=_BudgetSeek(stream), mode="r:", tarinfo=_SafeTarInfo
                )
            )
            total = 0
            for index, info in enumerate(self.tar):
                if index >= MEMBER_LIMIT:
                    raise ValueError("OCI container member limit reached")
                if info.isdir():
                    continue
                key = _name(info.name)
                if (
                    key in self.files
                    or info.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}
                    or info.sparse is not None
                ):
                    raise ValueError("invalid OCI container member")
                total += info.size
                if total > INPUT_LIMIT:
                    raise ValueError("OCI stored blob bytes exceed 2 GiB")
                self.files[key] = info
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    @contextmanager
    def opened(self, name):
        item = self.files.get(name)
        if item is None:
            raise ValueError("missing OCI descriptor blob")
        if isinstance(item, tarfile.TarInfo):
            stream = self.tar.extractfile(item)
            size = item.size
        elif isinstance(item, zipfile.ZipInfo):
            stream = self.zip.open(item)
            size = item.file_size
        else:
            stream = open_regular(item)
            size = os.fstat(stream.fileno()).st_size
        with stream:
            yield stream, size

    @contextmanager
    def descriptor(self, desc):
        digest = desc["digest"]
        if not isinstance(digest, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", digest
        ):
            raise ValueError("invalid OCI digest")
        with self.opened("blobs/sha256/" + digest[7:]) as (f, size):
            if type(desc.get("size")) is not int or size != desc["size"]:
                raise ValueError("invalid OCI descriptor size")
            sha = hashlib.sha256()
            checked = _LimitRead(f, size, sha)
            yield checked
            while checked.read(CHUNK):
                pass
            if checked.count != size or sha.hexdigest() != digest[7:]:
                raise ValueError("OCI descriptor digest mismatch")

    def index(self):
        with self.opened("index.json") as (f, size):
            if size > METADATA_LIMIT:
                raise ValueError("oversize OCI index")
            return f.read(size)

    def metadata(self, desc):
        if not isinstance(desc.get("size"), int) or desc["size"] > METADATA_LIMIT:
            raise ValueError("oversize OCI metadata")
        with self.descriptor(desc) as f:
            return f.read(METADATA_LIMIT)

    def layer(self, desc):
        self.layers += 1
        if self.layers > LAYER_LIMIT:
            raise ValueError("OCI layer count exceeds 64")
        entries = {}
        with self.descriptor(desc) as body:
            # Gzip recognition must leave all bytes available to the digest checker.
            first = body.read(2)

            class Prefixed:
                def __init__(self):
                    self.prefix = first

                def read(self, n):
                    head, self.prefix = self.prefix[:n], self.prefix[n:]
                    return head + body.read(n - len(head))

            stream = Prefixed()
            with ExitStack() as stack:
                if first == b"\x1f\x8b":
                    stream = stack.enter_context(
                        gzip.GzipFile(fileobj=stream, mode="rb")
                    )
                entries, consumed, retained, _ = scan_tar(
                    stream,
                    expanded_limit=EXPANDED_LIMIT - self.expanded,
                    retained=self.retained,
                    data_limit=EXPANDED_LIMIT - self.expanded,
                    allow_links=True,
                    max_members=OCI_LAYER_MEMBER_LIMIT,
                    retain_filter=image_application_member,
                )
                self.expanded += consumed
                self.retained = retained
        return entries


_SYSTEM_ROOTS = {"bin", "sbin", "lib", "lib32", "lib64", "libx32", "boot", "etc", "var",
                 "dev", "proc", "sys", "run", "srv", "media", "mnt"}
_RUNTIME_PACKAGES = ("node_modules/npm/", "node_modules/corepack/")


def image_application_member(name):
    """Whether a layer member may belong to the application rather than the OS image.

    Base layers (distribution files, the Python standard library, Node's bundled npm)
    would otherwise exhaust RETAIN_LIMIT before the application layers are read.
    Excluded members are still hashed and listed; only their bodies are not retained.
    """
    parts = name.split("/", 1)
    if parts[0] in _SYSTEM_ROOTS:
        return False
    if any(marker in name for marker in _RUNTIME_PACKAGES):
        return False
    if parts[0] != "usr":
        return True
    if name.startswith("usr/local/bin/"):
        return True
    return any(
        marker in name for marker in ("/site-packages/", "/dist-packages/", "/node_modules/")
    ) and not name.startswith("usr/lib/python3/dist-packages/")


def selected_member(name, stream, size, retained, retain=True):
    sha = hashlib.sha256()
    parts = []
    count = 0
    prefix = b""
    keep = False
    while chunk := stream.read(CHUNK):
        if count == 0:
            prefix = chunk[:4]
            p = PurePosixPath(name)
            native = prefix.startswith((b"\x7fELF", b"MZ")) or prefix in {
                bytes.fromhex(m)
                for m in (
                    "feedface",
                    "cefaedfe",
                    "feedfacf",
                    "cffaedfe",
                    "cafebabe",
                    "bebafeca",
                    "cafebabf",
                    "bfbafeca",
                )
            }
            keep = retain and (
                p.suffix.lower() in _SOURCE or p.name.lower() in _NAMES or native
            ) and size <= min(4 << 20, RETAIN_LIMIT - retained)
        count += len(chunk)
        if count > size:
            raise ValueError("archive member size changed")
        sha.update(chunk)
        if keep:
            parts.append(chunk)
    if count != size:
        raise ValueError("truncated archive member")
    return Member(
        count, sha.hexdigest(), b"".join(parts) if keep or not count else None, prefix
    )


def scan_tar(
    stream,
    *,
    expanded_limit,
    retained,
    data_limit,
    allow_links,
    max_members=MEMBER_LIMIT,
    retain_filter=None,
):
    """Account for the complete tar stream, including trailing blocks, before returning."""
    entries = {}
    consumed_data = 0
    checked = _LimitRead(stream, expanded_limit)
    with tarfile.open(fileobj=checked, mode="r|", tarinfo=_SafeTarInfo) as archive:
        for index, info in enumerate(archive):
            if index >= max_members:
                raise ValueError("tar member count exceeds budget")
            if info.isdir():
                continue
            name = _name(info.name)
            if name in entries:
                raise ValueError("repeated tar member")
            if allow_links and (info.issym() or info.islnk()):
                entries[name] = Member(0, None, None, b"")
                continue
            if (
                info.type not in {tarfile.REGTYPE, tarfile.AREGTYPE}
                or info.sparse is not None
                or info.size < 0
            ):
                raise ValueError("unsupported tar member")
            consumed_data += info.size
            if consumed_data > data_limit:
                raise ValueError("archive member bytes exceed budget")
            with archive.extractfile(info) as source:
                entry = selected_member(
                    name,
                    source,
                    info.size,
                    retained,
                    retain=retain_filter is None or retain_filter(name),
                )
            retained += len(entry.content) if entry.content else 0
            entries[name] = entry
    while checked.read(CHUNK):
        pass
    return entries, checked.count, retained, consumed_data


def read_source_snapshot(raw, limit, max_entries):
    magic = raw.read(2)
    raw.seek(0)
    if magic == b"PK":
        with mmap.mmap(raw.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            check_zip_directory(mapped, max_entries)
        entries = {}
        total = retained = 0
        with zipfile.ZipFile(raw) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                name = _name(info.filename)
                total += info.file_size
                if (
                    name in entries
                    or stat.S_ISLNK(info.external_attr >> 16)
                    or total > limit
                ):
                    raise ValueError("invalid or oversized source ZIP")
                with z.open(info) as stream:
                    entry = selected_member(name, stream, info.file_size, retained)
                entries[name] = entry
                retained += len(entry.content) if entry.content else 0
    else:
        with ExitStack() as stack:
            stream = (
                stack.enter_context(gzip.GzipFile(fileobj=raw))
                if magic == b"\x1f\x8b"
                else raw
            )
            entries, _, retained, total = scan_tar(
                stream,
                expanded_limit=limit + (16 << 20),
                retained=0,
                data_limit=limit,
                allow_links=False,
            )
    return entries, total
