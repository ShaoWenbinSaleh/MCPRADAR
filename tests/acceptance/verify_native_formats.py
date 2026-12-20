"""Verify real owned builds via the public CLI and emit compact evidence (no binaries)."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp_radar import __version__


def audit(path):
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_radar", "audit", "--kind", "binary", str(path)],
        check=False,
        capture_output=True,
        text=True,
        timeout=200,
    )
    if proc.returncode not in (0, 3):
        raise ValueError(proc.stderr)
    r = json.loads(proc.stdout)
    with path.open("rb") as f:
        assert r["source"]["sha256"] == hashlib.file_digest(f, "sha256").hexdigest()
    assert r["coverage"]["runtime"] == "not_run"
    return r


def packer_sample(path, name, version, temp):
    r = audit(path)
    header = r["details"]["binary"]
    assert any(m["name"] == name for m in header["packerIndicators"])
    record = {
        "packer": name,
        "buildToolVersion": version,
        "sha256": r["source"]["sha256"],
        "bytes": path.stat().st_size,
        "format": header["format"],
        "packerMarkers": header["packerIndicators"],
    }
    if name == "Nuitka":
        record["nativeCodeRegion"] = next(
            i for i in header["nativeCodeRegions"] if i["name"] == "__text"
        )
    elif name == "PyInstaller":
        scripts = header["embeddedArchive"]["scriptEntrypoints"]
        assert any(s["member"] == "first" for s in scripts)
        record["scriptEntries"] = scripts
    else:
        profile = next(p for p in r["details"]["packedSources"] if p["packer"] == name)
        assert profile["reason"] == "plaintext_ranges_only"
        entries = [e for e in profile["members"] if e["entrypoint"]]
        assert len(entries) == 1 and entries[0]["size"] > 0
        record["entry"] = entries[0]
    cuts = []
    raw = path.read_bytes()
    for length in (len(raw) // 2, len(raw) - 1):
        damaged = temp / "truncated.bin"
        damaged.write_bytes(raw[:length])
        actual = audit(damaged)
        reason = actual["details"].get("error", {}).get("reason")
        if not reason:
            reason = next(
                p["reason"]
                for p in actual["details"].get("packedSources", [])
                if p["packer"] == name and not p["members"]
            )
        assert reason and reason != "plaintext_ranges_only"
        cuts.append(
            {
                "bytes": length,
                "sha256": actual["source"]["sha256"],
                "reason": reason,
                "formatAnalysis": actual["coverage"]["format_analysis"],
            }
        )
    return {**record, "truncatedCopies": cuts}


def native_pairs(folder, temp):
    rows = {}
    for label, field in (
        ("elf", "staticSymbolTablePresent"),
        ("mach", "localSectionSymbolCount"),
        ("pe", "debugRecordTypes"),
    ):
        pair = []
        for mode in ("sym", "strip"):
            name = f"{label}-{mode}" + (".exe" if label == "pe" else "")
            r = audit(folder / name)
            header = r["details"]["binary"]
            value = header["offlineMetadata"][field] if label == "pe" else header[field]
            pair.append(
                {
                    "sha256": r["source"]["sha256"],
                    "format": header["format"],
                    field: value,
                    "text": next(
                        s
                        for s in header["nativeCodeRegions"]
                        if s["name"] in {".text", "__text"}
                    ),
                }
            )
        if label == "pe":
            assert "CODEVIEW" in pair[0][field] and "CODEVIEW" not in pair[1][field]
        else:
            assert pair[0][field] and not pair[1][field]
        rows[label] = pair
    fat = audit(folder / "mach-universal")["details"]["binary"]["slices"]
    assert {s["arch"] for s in fat} == {"arm64", "x86_64"}
    rows["universal"] = [
        {"arch": s["arch"], "sha256": s["sha256"], "offset": s["offset"]} for s in fat
    ]
    original = audit(folder / "mach-sym")["details"]["binary"]
    assert original["codeSignature"]["pageIntegrity"] == "integrity_verified"
    changed = bytearray((folder / "mach-sym").read_bytes())
    changed[original["nativeCodeRegions"][0]["offset"]] ^= 1
    target = temp / "macho-with-altered-code"
    target.write_bytes(changed)
    bad = audit(target)
    assert bad["details"]["binary"]["codeSignature"]["pageIntegrity"] == "invalid"
    assert any(f["severity"] == "high" for f in bad["findings"])
    absent = audit(folder / "mach-unsigned")["details"]["binary"]["codeSignature"][
        "pageIntegrity"
    ]
    assert absent == "absent"
    rows["machoCodePageVerification"] = ["integrity_verified", "invalid", absent]
    imported = audit(folder / "import-only")
    assert "_socket" in imported["details"]["binary"]["offlineMetadata"]["importNames"]
    assert not imported["findings"] and imported["coverage"]["runtime"] == "not_run"
    rows["importOnly"] = {
        "sha256": imported["source"]["sha256"],
        "symbol": "_socket",
        "runtime": "not_run",
    }
    direct = audit(folder / "pe-call.exe")
    info = direct["details"]["binary"]["offlineMetadata"]["importCalls"]
    match = next(
        call for call in info["sites"] if call["callee"] == "GetFileAttributesW"
    )
    assert (folder / "pe-call.exe").read_bytes()[
        match["memberOffset"] : match["memberOffset"] + 2
    ] == b"\xff\x15"
    rows["importCallSite"] = {"sha256": direct["source"]["sha256"], "evidence": match}
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temporary:
        temp = Path(temporary)
        packers = [
            packer_sample(args.builds / path, name, ver, temp)
            for path, name, ver in (
                ("outputs/pyinstaller-first", "PyInstaller", "6.17.0"),
                ("nuitka/nuitka-first", "Nuitka", "2.8.9"),
                ("bun-first", "Bun", "1.2.0"),
                ("pkg-first", "pkg", "5.8.1"),
                ("nexe-first", "nexe", "4.0.0-rc.6"),
            )
        ]
        native = native_pairs(args.builds, temp)
    args.output.write_text(
        json.dumps(
            {
                "cliVersion": __version__,
                "source": "self-authored build fixtures in tests/acceptance/formats",
                "runtime": "not_run",
                "packers": packers,
                "nativePairs": native,
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
