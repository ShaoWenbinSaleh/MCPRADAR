"""Run local release boundaries; use a controlled byte stream for registry download ceilings."""

import argparse
import gzip
import io
import json
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

from verify_format_budgets import M, audit, header, write_blocks

from mcp_radar import __version__, acquisition, npm


def basics(kind):
    if kind == "npm":
        return {
            "package/package.json": b'{"name":"owned-budget","version":"1.0.0","main":"main.js"}',
            "package/main.js": b'server.tool("budget_tool",{},()=>{});',
        }
    return {
        "owned/PKG-INFO": b"Name: owned-budget\nVersion: 1.0.0\n",
        "owned/main.py": b"@mcp.tool()\ndef budget_tool(): pass\n",
    }


def build(path, kind, total, compression=1):
    with (
        path.open("wb") as f,
        gzip.GzipFile(
            fileobj=f, mode="wb", compresslevel=compression, filename="", mtime=0
        ) as gz,
    ):
        prior = 0
        for name, body in basics(kind).items():
            gz.write(header(name, len(body)))
            gz.write(body.ljust(512, b"\0"))
            prior += 1024
        payload = total - prior - 1536
        gz.write(header(("package" if kind == "npm" else "owned") + "/opaque", payload))
        write_blocks(gz, payload)
        gz.write(bytes(1024))


def many(path, kind, n):
    files = basics(kind)
    root = "package" if kind == "npm" else "owned"
    with tarfile.open(path, "w:gz") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
        for i in range(n - len(files)):
            tar.addfile(tarfile.TarInfo(root + "/file" + str(i)))


def verify_registry(kind, path):
    # No production credentials, endpoints, monkeypatched ceilings or fake size headers.
    # Replace just the HTTP opener; exercise the same exact byte stream as a registry client.
    class Open:
        def open(self, *args, **kwargs):
            return path.open("rb")

    target = npm if kind == "npm" else acquisition
    with patch.object(target, "build_opener", return_value=Open()):
        try:
            if kind == "npm":
                assert (
                    len(
                        npm._download(
                            "https://registry.npmjs.org/owned/-/owned.tgz",
                            npm._DOWNLOAD_LIMIT,
                        )
                    )
                    == path.stat().st_size
                )
            else:
                with tempfile.TemporaryFile() as output:
                    acquisition._http(
                        "https://files.pythonhosted.org/owned.tar.gz",
                        "files.pythonhosted.org",
                        output,
                        acquisition.PYPI_LIMIT,
                    )
                    assert output.tell() == path.stat().st_size
        except ValueError as exc:
            return {"bytes": path.stat().st_size, "accepted": False, "reason": str(exc)}
    return {"bytes": path.stat().st_size, "accepted": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    out = parser.parse_args().output
    results = {
        "cliVersion": __version__,
        "registryFixture": "owned byte stream substituted at HTTP opener; actual production limit",
    }
    with tempfile.TemporaryDirectory() as t:
        path = Path(t) / "owned.tar.gz"
        for kind in ("npm", "pypi"):
            build(path, kind, 32 * M - (128 << 10), 0)
            assert path.stat().st_size < 32 * M
            with path.open("ab") as f:
                write_blocks(f, 32 * M - path.stat().st_size)
            for over in (0, 1):
                if over:
                    with path.open("ab") as f:
                        f.write(b"x")
                results[f"{kind}Download32MiBPlus{over}"] = r = verify_registry(
                    kind, path
                )
                assert r["accepted"] == (over == 0), r
                if not over:
                    results[f"{kind}LocalAt32MiB"] = r = audit(kind, path)
                    assert "budget_tool" in r["tools"], r
            build(path, kind, 128 * M)
            for over in (0, 1):
                if over:
                    with path.open("ab") as f:
                        f.write(gzip.compress(b"x", mtime=0))
                results[f"{kind}Expanded128MiBPlus{over}"] = r = audit(kind, path)
                if over:
                    key = "archive" if kind == "npm" else "format_analysis"
                    assert r["coverage"][key] == "failed", r
                else:
                    assert "budget_tool" in r["tools"], r
            for count in (5000, 5001):
                many(path, kind, count)
                results[f"{kind}Members{count}"] = r = audit(kind, path)
                assert ("budget_tool" in r["tools"]) == (count == 5000), r
    out.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
