"""Verify Mach-O CodeDirectory page hashes offline (Apple cs_blobs.h)."""

import hashlib
import hmac
import struct

_HASHES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}


def _directory(data, signature_start, blob):
    if len(blob) < 44:
        raise ValueError("short CodeDirectory")
    _, length, version, flags, hashes, ident, special, count, limit = (
        struct.unpack_from(">9I", blob)
    )
    size, algorithm, _, page = struct.unpack_from("4B", blob, 36)
    if length != len(blob) or limit > signature_start or ident >= length:
        raise ValueError("invalid CodeDirectory extent")
    if version >= 0x20100:
        if len(blob) < 48 or struct.unpack_from(">I", blob, 44)[0]:
            return "unavailable"
    if version >= 0x20300 and not limit:
        if len(blob) < 64:
            raise ValueError("missing CodeDirectory 64-bit extent")
        limit = struct.unpack_from(">Q", blob, 56)[0]
    if (
        algorithm not in _HASHES
        or size != _HASHES[algorithm][1]
        or page > 24
        or count > 100000
        or limit > signature_start
        or not limit
    ):
        return "unavailable"
    page_bytes = (1 << page) if page else limit
    if (
        count != (limit + page_bytes - 1) // page_bytes
        or hashes < special * size
        or hashes + count * size > length
    ):
        raise ValueError("invalid CodeDirectory hash table")
    for index in range(count):
        part = memoryview(data)[
            index * page_bytes : min(limit, (index + 1) * page_bytes)
        ]
        expected = blob[hashes + index * size : hashes + (index + 1) * size]
        if not hmac.compare_digest(
            hashlib.new(_HASHES[algorithm][0], part).digest()[:size], expected
        ):
            return "invalid"
    return "integrity_verified"


def verify_code_pages(data, extent):
    evidence = {
        "publisherTrust": "unavailable",
        "notarization": "unavailable",
        "basis": "embedded CodeDirectory executable page hashes only",
    }
    if extent is None:
        return {**evidence, "pageIntegrity": "absent"}
    start, size = extent
    try:
        if not 0 < size <= 32 << 20 or start + size > len(data):
            raise ValueError("invalid signature extent")
        blob = memoryview(data)[start : start + size]
        magic, length, count = struct.unpack_from(">III", blob)
        if (
            magic != 0xFADE0CC0
            or length > size
            or count > 128
            or 12 + 8 * count > length
        ):
            raise ValueError("invalid signature index")
        states = []
        for i in range(count):
            slot, offset = struct.unpack_from(">II", blob, 12 + 8 * i)
            if slot != 0 and not 0x1000 <= slot < 0x1005:
                continue
            if offset < 12 + 8 * count or offset + 8 > length:
                raise ValueError("invalid signature directory offset")
            magic, n = struct.unpack_from(">II", blob, offset)
            if magic != 0xFADE0C02 or offset + n > length or n < 44:
                raise ValueError("invalid signature directory extent")
            states.append(_directory(data, start, blob[offset : offset + n]))
        status = (
            "invalid"
            if "invalid" in states
            else "integrity_verified"
            if states and all(s == "integrity_verified" for s in states)
            else "unavailable"
        )
    except (ValueError, struct.error):
        status = "unavailable"
    return {**evidence, "pageIntegrity": status}
