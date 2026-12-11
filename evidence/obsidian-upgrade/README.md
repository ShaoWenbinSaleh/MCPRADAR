# Obsidian Real Upgrade Version Pair

In the same temporary workspace, ingest, inspect and compare were run on two wheels pinned by their PyPI file digests. Each report records the file SHA-256, and RECORD checks completed for both wheels. 0.2.3 was already used in the previous round's credential debugging, so this pair is a real-upgrade regression. [Old version report](0.1.0.json) · [New version report](0.2.3.json) · [Comparison result](comparison.json)

- Both versions require OBSIDIAN_API_KEY. The old version refuses a missing value at mcp_obsidian/server.py lines 27–29 and tools.py lines 12–14; the new version does so at lines 26–28 and lines 12, 15–16 respectively. The moved evidence did not trigger a change in credential requirements.
- The old version's mcp_obsidian/obsidian.py lines 9–11 set default protocol, host and port values. The new version's lines 11–13 take defaults from OBSIDIAN_PROTOCOL, OBSIDIAN_HOST and OBSIDIAN_PORT. The original comparison missed these three; the new comparison keeps three pieces of new-version configuration evidence. The old version's startup-condition analysis is partial, and the automatic conclusion stays unknown.
- Both rounds only read the releases statically. User deployment values, actual connections and database permissions are outside the scope of this verification.
