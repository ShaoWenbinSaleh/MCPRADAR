import importlib.util
import os
from pathlib import Path
import struct
import unittest

from mcp_radar.native_metadata import inspect_native


def elf_with_build_id():
    note = struct.pack("<III", 4, 16, 3) + b"GNU\0" + bytes(range(16))
    names = b"\0.shstrtab\0.note.gnu.build-id\0"
    shoff = 64 + len(note) + len(names)
    header = b"\x7fELF\x02\x01\x01" + bytes(9)
    header += struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1
    )
    strings = struct.pack(
        "<IIQQQQIIQQ", 1, 3, 0, 0, 64 + len(note), len(names), 0, 0, 1, 0
    )
    note_header = struct.pack("<IIQQQQIIQQ", 11, 7, 0, 0, 64, len(note), 0, 0, 4, 0)
    return header + note + names + bytes(64) + strings + note_header


def empty_pe(certificate=False):
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 132, 0x8664, 1, 0, 0, 0, 240, 0x22)
    opt = 152
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<II", data, opt + 32, 4096, 512)
    struct.pack_into("<II", data, opt + 56, 8192, 512)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into(
        "<8sIIIIIIHHI",
        data,
        opt + 240,
        b".text",
        1,
        4096,
        512,
        512,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    if certificate:
        struct.pack_into("<II", data, opt + 112 + 4 * 8, len(data), 16)
        data.extend(bytes(16))
    return bytes(data)


@unittest.skipUnless(importlib.util.find_spec("lief"), "optional LIEF parser missing")
class NativeMetadataTest(unittest.TestCase):
    def test_build_id(self):
        metadata = inspect_native(elf_with_build_id(), "ELF")
        self.assertEqual(metadata["gnuBuildId"], bytes(range(16)).hex())
        self.assertTrue(
            any(s["name"] == ".note.gnu.build-id" for s in metadata["sections"])
        )

    def test_pe_absent_or_unparseable_signature(self):
        for exists, state in ((False, "absent"), (True, "unknown")):
            with self.subTest():
                metadata = inspect_native(empty_pe(exists), "PE")
                signature = metadata["embeddedSignature"]
                self.assertEqual(signature["state"], state)
                self.assertEqual(signature["publisherTrust"], "unavailable")
                self.assertEqual(signature["revocation"], "unavailable")

    @unittest.skipUnless(
        os.environ.get("MCPRADAR_TEST_SIGNED_PE"), "no external signed fixture"
    )
    def test_offline_pe_integrity(self):
        data = Path(os.environ["MCPRADAR_TEST_SIGNED_PE"]).read_bytes()
        metadata = inspect_native(data, "PE")
        signature = metadata["embeddedSignature"]
        self.assertEqual(signature["state"], "integrity_verified")
        self.assertEqual(signature["publisherTrust"], "unavailable")
        self.assertEqual(signature["revocation"], "unavailable")
        changed = bytearray(data)
        changed[metadata["sections"][0]["offset"]] ^= 1
        self.assertEqual(
            inspect_native(bytes(changed), "PE")["embeddedSignature"]["state"],
            "invalid",
        )
