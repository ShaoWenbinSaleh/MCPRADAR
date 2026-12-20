"""Scope-local identifier signals, using Unicode 15.0 UTS #39 confusables."""

import unicodedata
from collections import defaultdict
from functools import lru_cache
from importlib.resources import files

SECURITY_DATA_VERSION = "15.0.0"


@lru_cache(maxsize=1)
def _table():
    data = files("mcp_radar").joinpath("data/confusables-15.0.txt")
    mappings = {}
    with data.open(encoding="ascii") as stream:
        for line in stream:
            if not line.strip() or line.startswith("#"):
                continue
            source, target = line.split(";")
            mappings[int(source, 16)] = "".join(chr(int(x, 16)) for x in target.split())
    return mappings


def skeleton(name: str) -> str:
    """Revision-26 skeleton: NFD, the MA mapping, then NFD again."""
    return unicodedata.normalize(
        "NFD", unicodedata.normalize("NFD", name).translate(_table())
    )


def add_name_signals(result: dict) -> dict:
    """Return a new result with declaration-level evidence grouped by service/kind.

    Call once on each raw result, before assigning decision severity or object IDs.
    Original strings in the input remain exactly as observed.
    """
    objects = result.get("details", {}).get("objects", {})
    collections = [
        ("tools", objects.get("tools", [])),
        ("prompts", objects.get("prompts", [])),
        ("tools", result.get("details", {}).get("toolDeclarations", [])),
    ]
    findings = []
    seen_rules = set()
    for kind, entries in collections:
        groups = defaultdict(dict)
        for obj in entries:
            if not isinstance(obj, dict):
                continue
            name = obj.get("name")
            if not isinstance(name, str) or not 0 < len(name) <= 1024:
                continue
            # Static rows without a resolved server key are compared within the
            # same source member. Remote inventories belong to one observed service.
            evidence = obj.get("evidence")
            service = obj.get("serviceKey") or (
                evidence.get("member", "") if isinstance(evidence, dict) else ""
            )
            if not isinstance(service, str):
                continue
            groups[(service, skeleton(name))].setdefault(name, evidence)
        for (service, _), names in groups.items():
            if len(names) < 2:
                continue
            forms = sorted(names)
            identity = (kind, service, tuple(forms))
            if identity in seen_rules:
                continue
            seen_rules.add(identity)
            reason = (
                "canonical_equivalence"
                if len({unicodedata.normalize("NFC", n) for n in forms}) == 1
                else "confusable_skeleton"
            )
            findings.append(
                {
                    "title": "Review visually confusable MCP identifiers",
                    "severity": "low",
                    "evidence": {
                        "layer": "declaration",
                        "objectKind": kind,
                        "service": service,
                        "rule": reason,
                        "confusablesVersion": SECURITY_DATA_VERSION,
                        "normalizationVersion": unicodedata.unidata_version,
                        "objects": [{"name": n, "location": names[n]} for n in forms],
                    },
                }
            )
    return {**result, "findings": [*result["findings"], *findings]}
