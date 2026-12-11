"""Produce the same self-contained npm fixture without npm install or pack hooks."""

import gzip
import io
from pathlib import Path
import sys
import tarfile


def pack(output):
    with (
        Path(output).open("xb") as stream,
        gzip.GzipFile(fileobj=stream, filename="", mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w") as package,
    ):
        for name in ("package.json", "server.js"):
            payload = Path(__file__).with_name(name).read_bytes()
            member = tarfile.TarInfo("package/" + name)
            member.mode = 0o755 if name.endswith(".js") else 0o644
            member.size = len(payload)
            package.addfile(member, io.BytesIO(payload))


if __name__ == "__main__":
    pack(sys.argv[1])
