"""Read bounded, documented plaintext JS ranges from selected executable layouts.

Format references: oven-sh/bun v1.2.0 StandaloneModuleGraph.zig (appended graph),
vercel/pkg producer.ts and packer.ts (uncompressed content store), and
nexe/nexe compiler.ts (_assembleDeliverable). Never evaluate embedded prelude code.
"""

import json
import re
import struct
from pathlib import PurePosixPath

from .validation import require_json_type

MAX_SOURCE = 2 << 20
MAX_TOTAL = 8 << 20
MAX_ENTRIES = 5000


def _range(data, start, size):
    if (
        type(start) is not int
        or type(size) is not int
        or min(start, size) < 0
        or start + size > len(data)
    ):
        raise ValueError("invalid_range")
    return memoryview(data)[start : start + size]


def _bun(data):
    trailer = b"\n---- Bun! ----\n"
    pos = len(data) - len(trailer) - 8
    if data[pos : pos + len(trailer)] != trailer or struct.unpack_from(
        "<Q", data, len(data) - 8
    )[0] != len(data):
        raise ValueError("unsupported_bun_graph_layout")
    pos -= 24
    if pos < 0:
        raise ValueError("missing_bun_offsets")
    length, table, table_len, entry_id = struct.unpack_from("<QIII", data, pos)
    if (
        length > pos
        or not table_len
        or table_len % 36
        or table_len // 36 > MAX_ENTRIES
        or entry_id >= table_len // 36
    ):
        raise ValueError("unsupported_bun_graph_layout")
    graph = _range(data, pos - length, length)
    rows = _range(graph, table, table_len)
    for i in range(table_len // 36):
        no, ns, co, cs = struct.unpack_from("<IIII", rows, 36 * i)
        if ns > 4096:
            raise ValueError("invalid_bun_module_name")
        name = bytes(_range(graph, no, ns)).decode("utf8")
        body = _range(graph, co, cs)
        yield name, pos - length + co, body, i == entry_id


def _pkg(data):
    # Read fixed positions supplied by the pkg bootstrap in the executable.
    positions = {}
    for key in ("PAYLOAD_POSITION", "PAYLOAD_SIZE", "PRELUDE_POSITION", "PRELUDE_SIZE"):
        pat = (
            rb"\bvar\s+"
            + key.encode()
            + rb"""\s*=\s*(['"]?)([0-9]{1,12})[ ]*\1\s*\|\s*0"""
        )
        found = re.search(pat, data)
        if not found:
            raise ValueError("unsupported_pkg_bootstrap")
        positions[key] = int(found[2])
    payload = _range(data, positions["PAYLOAD_POSITION"], positions["PAYLOAD_SIZE"])
    if (
        positions["PRELUDE_POSITION"] != positions["PAYLOAD_POSITION"] + len(payload)
        or positions["PRELUDE_SIZE"] > MAX_TOTAL
    ):
        raise ValueError("invalid_pkg_prelude_extent")
    prelude = bytes(
        _range(data, positions["PRELUDE_POSITION"], positions["PRELUDE_SIZE"])
    ).decode("utf8")
    divider = prelude.rfind("},\n{")
    if divider < 0:
        raise ValueError("unsupported_pkg_vfs_layout")
    decoder = json.JSONDecoder()
    cursor = divider + 3
    fields = []
    for _ in range(5):
        value, cursor = decoder.raw_decode(prelude, cursor)
        fields.append(value)
        if len(fields) < 5:
            comma = re.compile(r"\s*,\s*").match(prelude, cursor)
            if comma is None:
                raise ValueError("invalid_pkg_vfs_arguments")
            cursor = comma.end()
    vfs, entrypoint, _, _, compress = fields
    if not isinstance(vfs, dict) or len(vfs) > MAX_ENTRIES or compress != 0:
        raise ValueError("unsupported_pkg_compression_or_vfs")
    for path, slots in vfs.items():
        require_json_type(slots, dict, "invalid_pkg_file_record")
        pair = slots.get("1")
        if pair is None:  # Content omitted in bytecode-only releases.
            continue
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError("invalid_pkg_content_record")
        yield (
            path,
            positions["PAYLOAD_POSITION"] + pair[0],
            _range(payload, *pair),
            path == entrypoint,
        )


def _nexe(data):
    marker = b"<nexe~~sentinel>"
    pos = len(data) - len(marker) - 16
    if pos < 0 or data[pos : pos + len(marker)] != marker:
        raise ValueError("unsupported_nexe_layout")
    code, assets = struct.unpack_from("<dd", data, pos + len(marker))
    if (
        not code.is_integer()
        or not assets.is_integer()
        or min(code, assets) < 0
        or code + assets > pos
    ):
        raise ValueError("invalid_nexe_ranges")
    start = pos - int(code + assets)
    yield "launch.js", start, _range(data, start, int(code)), True


def packed_js(data):
    """Return retained source members and independently report each format's coverage."""
    members = {}
    inspections = []
    remaining = MAX_TOTAL
    for label, marker, reader in (
        ("Bun", b"\n---- Bun! ----\n", _bun),
        ("pkg", b"PAYLOAD_POSITION", _pkg),
        ("nexe", b"<nexe~~sentinel>", _nexe),
    ):
        if data.find(marker)<0:
            continue
        profile = {"packer": label, "state": "partial", "members": []}
        inspections.append(profile)
        try:
            for path, offset, body, entrypoint in reader(data):
                if not isinstance(path, str) or len(path) > 4096:
                    raise ValueError("invalid_module_name")
                path = path.replace("\\", "/").lstrip("/")
                if (
                    ".." in PurePosixPath(path).parts
                    or any(ord(c) < 32 for c in path)
                    or not (
                        entrypoint and label == "Bun" and bytes(body[:7]) == b"// @bun"
                    )
                    and not path.lower().endswith(
                        (".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx")
                    )
                ):
                    continue
                member = f"{label}!/{path}"
                if not 0 < len(body) <= min(remaining, MAX_SOURCE) or member in members:
                    profile["reason"] = "missing_duplicate_or_oversized_source"
                    continue
                source = bytes(body)
                source.decode("utf8")
                analysis_name = (
                    member if "." in PurePosixPath(path).name else member + ".js"
                )
                members[analysis_name] = source
                remaining -= len(source)
                profile["members"].append(
                    {
                        "member": member,
                        "analysisMember": analysis_name,
                        "offset": offset,
                        "size": len(source),
                        "entrypoint": entrypoint,
                    }
                )
            profile.setdefault(
                "reason",
                "plaintext_ranges_only"
                if profile["members"]
                else "no_plaintext_sources",
            )
        except (ValueError, TypeError, struct.error, RecursionError):
            profile["reason"] = "unrecognized_or_invalid_layout"
    return members, inspections
