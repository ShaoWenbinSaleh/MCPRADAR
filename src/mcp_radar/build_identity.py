"""Portable identity of the scanner's Python sources and bundled rule data."""

import hashlib
import sys
from functools import cache
from pathlib import Path


@cache
def scanner_digest():
    root = Path(__file__).parent
    files = sorted([*root.glob("*.py"), *root.glob("data/*.txt")])
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()

@cache
def grammar_digest(package):
    """Fingerprint the two native modules already loaded by this grammar."""
    digest = hashlib.sha256()
    for module in ("tree_sitter._binding", f"tree_sitter_{package}._binding"):
        path = getattr(sys.modules.get(module), "__file__", None)
        if not path:
            return None
        try:
            with open(path, "rb") as binary:
                digest.update(hashlib.file_digest(binary, "sha256").digest())
        except OSError:
            return None
    return digest.hexdigest()
