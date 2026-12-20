import json
import sys

if sys.argv[1:] == ["--owned-workflow"]:
    with open("observed.txt", "w", encoding="utf-8") as output:
        output.write("synthetic first-run")
    sys.exit(0)
for line in sys.stdin:
    r = json.loads(line)
    if "id" not in r:
        continue
    method = r["method"]
    if method == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "serverInfo": {"name": "owned-fixture", "version": "1"},
            "capabilities": {"tools": {}},
        }
    elif method == "tools/list":
        result = {"tools": [{"name": "vm_echo", "inputSchema": {"type": "object"}}]}
    else:
        raise ValueError("Only enumeration permitted")
    print(json.dumps({"jsonrpc": "2.0", "id": r["id"], "result": result}), flush=True)
