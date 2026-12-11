"""Opt-in boundary run; uses disposable sparse/streamed fixtures, never runs their contents."""

import argparse
import gzip
import hashlib
import io
import json
import random
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

from mcp_radar import __version__

M = 1 << 20
G = 1 << 30
BLOCK = bytes(M)


def audit(kind, path):
    t = time.monotonic()
    p = subprocess.run(
        [sys.executable, "-m", "mcp_radar", "audit", "--kind", kind, str(path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if p.returncode not in (0, 2, 3):
        raise ValueError(p.stderr)
    r = json.loads(p.stdout) if p.stdout else {}
    details = r.get("details", {})
    nested = []
    missing = []

    def visit(node):
        missing.extend(node.get("uninspectedContainers", []))
        for entry in node.get("nestedExtensions", []):
            nested.append(entry["member"])
            visit(entry["details"])

    visit(details)
    return {
        "bytes": path.stat().st_size if path.is_file() else None,
        "nestedInspected": nested,
        "depthOmissions": missing,
        "sha256": r.get("source", {}).get("sha256"),
        "seconds": round(time.monotonic() - t, 2),
        "exit": p.returncode,
        "coverage": r.get("coverage", {}),
        "error": r.get("details", {}).get("error", p.stderr.strip() or None),
        "budget": r.get("details", {}).get("ociReadBudget")
        or r.get("details", {}).get("extensionBudget")
        or details.get("sourceReadBudget"),
        "tools": [d["name"] for d in r.get("details", {}).get("toolDeclarations", [])],
    }


def write_blocks(f, size, block=BLOCK):
    while size:
        n = min(M, size)
        f.write(block[:n])
        size -= n


def header(name, size):
    info = tarfile.TarInfo(name)
    info.size = size
    return info.tobuf(tarfile.USTAR_FORMAT)


def layer(path, total, block=BLOCK, *, compression=1):
    with (
        path.open("wb") as f,
        gzip.GzipFile(
            fileobj=f, mode="wb", compresslevel=compression, mtime=0, filename=""
        ) as gz,
    ):
        js = b'server.tool("large_image_tool",{},()=>{});'
        gz.write(header("main.js", len(js)))
        gz.write(js.ljust(512, b"\0"))
        length = total - 2560
        assert length > 0 and length % 512 == 0
        gz.write(header("opaque.dat", length))
        write_blocks(gz, length, block)
        gz.write(bytes(1024))


def archive(path, layer_path, n=1):
    files = {}

    def store(b):
        digest = hashlib.sha256(b).hexdigest()
        files["blobs/sha256/" + digest] = b
        return {"digest": "sha256:" + digest, "size": len(b)}

    size = layer_path.stat().st_size
    with layer_path.open("rb") as stream:
        sha = hashlib.file_digest(stream, "sha256").hexdigest()
    d = {"digest": "sha256:" + sha, "size": size}
    cfg = store(
        b'{"os":"linux","architecture":"arm64","config":{"Entrypoint":["/main.js"]}}'
    )
    manifest = store(
        json.dumps({"schemaVersion": 2, "config": cfg, "layers": [d] * n}).encode()
    )
    files["index.json"] = json.dumps(
        {"schemaVersion": 2, "manifests": [manifest]}
    ).encode()
    with tarfile.open(path, "w:") as tar:
        item = tarfile.TarInfo("blobs/sha256/" + sha)
        item.size = size
        with layer_path.open("rb") as stream:
            tar.addfile(item, stream)
        for name, b in files.items():
            i = tarfile.TarInfo(name)
            i.size = len(b)
            tar.addfile(i, io.BytesIO(b))


def extension(path, padding, *, method=zipfile.ZIP_STORED, child=None):
    with zipfile.ZipFile(path, "w", compression=method) as z:
        z.writestr(
            "manifest.json",
            '{"name":"big","server":{"type":"node","entry_point":"main.js"}}',
        )
        z.writestr("main.js", 'server.tool("extension_tool",{},()=>{});')
        with z.open("payload.dat", "w") as target:
            write_blocks(target, padding)
        if child is not None:
            z.writestr("child.mcpb", child)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    results = {"cliVersion": __version__}
    with tempfile.TemporaryDirectory() as t:
        root = Path(t)
        layer_file = root / "layer.gz"
        oci = root / "oci.tar"
        layer(layer_file, 4 * G)
        archive(oci, layer_file)
        unpadded = oci.stat().st_size
        with oci.open("r+b") as f:
            f.truncate(2 * G)
        results["ociExactInputAndExpansion"] = x = audit("oci", oci)
        x["unpaddedContainerBytes"] = unpadded
        x["gzipLayerBytes"] = layer_file.stat().st_size
        assert (
            x["coverage"]["oci_layers"] == "complete"
            and x["budget"]["expandedTarBytesRead"] == 4 * G
            and "large_image_tool" in x["tools"]
        ), x
        with oci.open("r+b") as f:
            f.truncate(2 * G + 1)
        results["ociInputPlusOne"] = x = audit("oci", oci)
        assert x["exit"] in (2, 3) and x["error"], x
        with layer_file.open("ab") as f:
            f.write(gzip.compress(b"x", mtime=0))
        archive(oci, layer_file)
        results["ociExpansionPlusOne"] = x = audit("oci", oci)
        assert x["coverage"].get("format_analysis") == "failed", x
        layer(layer_file, 160 * M, random.Random(0).randbytes(M))
        archive(oci, layer_file)
        results["ociLargeCompressedLayer"] = x = audit("oci", oci)
        x["gzipLayerBytes"] = layer_file.stat().st_size
        assert (
            x["gzipLayerBytes"] > 128 * M
            and x["budget"]["expandedTarBytesRead"] == 160 * M
            and x["coverage"]["oci_layers"] == "complete"
        ), x
        layer(layer_file, 2 * G - M, compression=0)
        archive(oci, layer_file)
        live = oci.stat().st_size
        assert live <= 2 * G and layer_file.stat().st_size > 2 * G - M
        with oci.open("r+b") as f:
            f.truncate(2 * G)
        results["ociDenseInputBoundary"] = x = audit("oci", oci)
        x["unpaddedContainerBytes"] = live
        x["gzipLayerBytes"] = layer_file.stat().st_size
        assert (
            x["budget"]["expandedTarBytesRead"] == 2 * G - M
            and x["coverage"]["oci_layers"] == "complete"
        ), x
        layer(layer_file, 10240)
        archive(oci, layer_file)
        zipped = root / "layout.zip"
        with zipfile.ZipFile(zipped, "w") as z, tarfile.open(oci) as tar:
            for item in tar:
                z.writestr(item.name, tar.extractfile(item).read())
        results["ociZIPLayout"] = x = audit("oci", zipped)
        assert "large_image_tool" in x["tools"], x
        for n in (64, 65):
            archive(oci, layer_file, n)
            results[f"ociLayers{n}"] = x = audit("oci", oci)
            assert (x["coverage"].get("oci_layers") == "complete") == (n == 64), x
        ext = root / "large.mcpb"
        extension(ext, 0)
        overhead = ext.stat().st_size
        extension(ext, 256 * M - overhead)
        results["extensionExactInput"] = x = audit("extension", ext)
        assert (
            x["bytes"] == 256 * M and x["coverage"]["format_analysis"] == "complete"
        ), x
        with ext.open("ab") as f:
            f.write(b"x")
        results["extensionInputPlusOne"] = x = audit("extension", ext)
        assert x["exit"] in (2, 3) and x["error"], x
        manifest_size = len(
            b'{"name":"big","server":{"type":"node","entry_point":"main.js"}}'
        ) + len(b'server.tool("extension_tool",{},()=>{});')
        for over in (0, 1):
            extension(ext, 256 * M - manifest_size + over, method=zipfile.ZIP_DEFLATED)
            results[f"extensionExpanded256MiBPlus{over}"] = x = audit("extension", ext)
            if over:
                assert x["coverage"].get("format_analysis") == "failed", x
            else:
                assert x["budget"]["expandedMemberBytes"] == 256 * M, x
        extension(ext, 0)
        for i in range(1, 6):
            child = ext.read_bytes()
            extension(ext, 0, child=child)
            if i in (4, 5):
                results[f"extensionDepth{i}"] = x = audit("extension", ext)
                assert len(x["nestedInspected"]) == 4 and bool(x["depthOmissions"]) == (
                    i == 5
                ), x
        extension(ext, 180 * M, method=zipfile.ZIP_DEFLATED)
        child = ext.read_bytes()
        extension(ext, 86 * M, method=zipfile.ZIP_DEFLATED, child=child)
        results["extensionSharedParentBudget"] = x = audit("extension", ext)
        assert x["coverage"]["format_analysis"] == "failed", x
        source = root / "tree"
        source.mkdir()
        (source / "server.js").write_text('server.tool("original_tree", {}, ()=>{});')
        with (source / "opaque.dat").open("wb") as f:
            f.truncate(512 * M - (source / "server.js").stat().st_size)
        results["source512MiBWorktree"] = x = audit("git", source)
        assert (
            x["budget"]["memberBytesRead"] == 512 * M and "original_tree" in x["tools"]
        ), x
        with (source / "opaque.dat").open("ab") as f:
            f.write(b"x")
        results["sourceWorktreePlusOne"] = x = audit("git", source)
        assert x["error"], x
        binary = root / "oversized.elf"
        binary.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(57))
        with binary.open("r+b") as f:
            f.truncate(512 * M)
        results["binaryExactInput"] = x = audit("binary", binary)
        assert x["coverage"]["format_analysis"] == "complete", x
        with binary.open("ab") as f:
            f.write(b"x")
        results["binaryInputPlusOne"] = x = audit("binary", binary)
        assert x["exit"] in (2, 3) and x["error"], x
    args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
