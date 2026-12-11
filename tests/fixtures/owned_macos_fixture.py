"""Owned, stdlib-only acceptance fixture for macOS R1 and D3."""

import hashlib
import json
import os
from pathlib import Path
import socket
import sys

if sys.argv[1:2] == ["--owned-read"]:
    content = Path("fixture-input.bin").read_bytes()
    with socket.create_connection(
        ("127.0.0.1", int(os.environ["MCP_RADAR_FIXTURE_PORT"])), timeout=5
    ) as peer:
        peer.sendall(hashlib.sha256(content).hexdigest().encode() + b"\n")
else:
    for line in sys.stdin:
        req = json.loads(line)
        if "id" not in req:
            continue
        if req["method"] == "initialize":
            reply = {
                "protocolVersion": "2025-11-25",
                "serverInfo": {"name": "mac-fixture", "version": "1"},
                "capabilities": {"tools": {}},
            }
        elif req["method"] == "tools/list":
            reply = {"tools": [{"name": "vm_echo", "inputSchema": {"type": "object"}}]}
        else:
            raise ValueError("Only protocol inventory is supported")
        print(
            json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": reply}), flush=True
        )
