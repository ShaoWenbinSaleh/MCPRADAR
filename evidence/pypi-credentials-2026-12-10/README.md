# 2026-12-10 · Credential Classification of Real PyPI MCP Packages

Five sampling attempts obtained four real wheels. Two of the three pre-registered packages in the first batch succeeded; the pre-registered Tavily package name returned 404 on PyPI. SQLite was added before the initial reports were viewed; Obsidian was registered separately after reading the first batch's source and before changing any rules. None of the four packages appears in this repository's existing rules, tests or blind-test records. Sample selection, review and fixes were all done by the same auditor. [Pre-registration and order of additions](protocol.md)

The initial run missed two credentials, put four ordinary settings in the credential list and correctly identified one credential required at startup. Counts here are per "release × variable". All four ordinary settings were originally judged `unconfirmed` and were not flagged as required at startup. After the fix, a retest on the same bytes shows all seven matching the source reading in the table below.

## Item-by-item check

Line numbers refer to the Python members of the corresponding wheel in [samples.json](samples.json). The file names of the first three packages start with `mcp_server_perplexity/`, `mcp_server_qdrant/` and `mcp_server_sqlite/` respectively; the additional batch starts with `mcp_obsidian/`.

| Release and variable | Source basis and consequence when missing | Frozen initial run → same-sample retest |
|---|---|---|
| Perplexity 0.1.2 · `PERPLEXITY_API_KEY` | `server.py:1,10` imports getenv from os and reads it at module load; missing returns None. The startup and enumeration paths (`116–129`, `17–21`) do not refuse when it is missing. The tool handler `86–104` inserts the value into a request header, producing `Bearer None` when missing, and then checks the response status. Whether the remote accepts the request was not observed. | Missed → `unconfirmed`, with `tool_request_header`, the handler, and the read and use line numbers. |
| Qdrant 0.8.1 · `QDRANT_API_KEY` | `main.py:20–24` imports the server, and `server.py:9–11` builds the settings model. `settings.py:74–85` declares an environment alias for a nullable field defaulting to None; `108–115` rejects an explicit key or remote address in local-path mode. `mcp_server.py:68–74` and `qdrant.py:46–52` pass the value to the client. The deployer can require authentication. | Missed → configuration-level `optional`, with `settings_field` and the field location. |
| SQLite 2025.4.25 · `PYTHONIOENCODING` | `server.py:17–20` resets the standard stream encoding only on Windows when the variable is missing. `__init__.py:9–14` accepts a database path with a default, and `server.py:116,143` opens the database by local path. No credential reads were found in the package. | Credential list `unconfirmed` → `environmentSettings.stdio_encoding`, with an empty credential list. |
| Obsidian 0.2.3 · `OBSIDIAN_API_KEY` | `__init__.py:16–21` imports the server; `server.py:16–18` loads dotenv before importing tools. During import, `tools.py:12,15–16` defaults to an empty string and raises when it is empty; `server.py:26–28` has another missing-value check. Tool calls pass it to the client through `tools.py:46–47`, and `obsidian.py:31–35` builds the authentication header. | `required` → `required`, now locating both refusal branches. |
| Obsidian · `OBSIDIAN_HOST` | `obsidian.py:12,23,28–29` and `tools.py:13,47` show that a missing value uses the loopback host, and the value goes into the connection address. | Credential list `unconfirmed` → connection setting `host`. |
| Obsidian · `OBSIDIAN_PORT` | `obsidian.py:13,24,28–29` show that a missing value uses port 27124, converted to an integer and put into the connection address. | Credential list `unconfirmed` → connection setting `port`. |
| Obsidian · `OBSIDIAN_PROTOCOL` | `obsidian.py:11,18–21,28–29` show that a missing value uses HTTPS, and the chosen protocol goes into the connection address. | Credential list `unconfirmed` → connection setting `protocol`. |

Qdrant's URL, collection name, storage path, embedding model, tool descriptions and filter settings are other configuration. The check covers the Python members, console entries and the configuration paths above in these four wheels. Reads inside SDKs and server-side authentication policies are outside the scope of this observation.

## Reproduction materials

- The [frozen scanner wheel](mcp_radar-0.3.5-py3-none-any.whl) has SHA-256 `3505664627d28a4784e07835bd6e46400d40788d8e21fbf27b3cd695adea1b62`. The [fixed wheel](retest/mcp_radar-0.3.5-py3-none-any.whl) is `722d7a41fdc8ecbc0189ff7ee5fe3fdebf2f5d622ada73f4fadc102bb4e31b58`. They are different workspace builds with the same version number, each installed in its own environment.
- Wheels were fetched from PyPI by the version and file name in the list and verified against the official file SHA-256. Both rounds scanned the same bytes offline with `mcp-radar audit --kind pypi <wheel>`; all four reports have wheel RECORD checks `complete`, startup-condition coverage `partial` and CLI exit code 3. Business calls are zero. [Pinned samples and digests](samples.json)
- The full regression has 153 tests: 146 pass and 7 are skipped conditionally for lack of a VM, a signed PE sample or the Swift parser. Three new regressions cover import aliases and shadowing, tool header usage, settings models and validators, empty-string missing-value checks and ordinary setting classification.

| Version source | Frozen initial report | Fixed retest report |
|---|---|---|
| [Perplexity 0.1.2](https://pypi.org/project/mcp-server-perplexity/0.1.2/) | [Initial](baseline/mcp-server-perplexity.json) | [Retest](retest/mcp-server-perplexity.json) |
| [Qdrant 0.8.1](https://pypi.org/project/mcp-server-qdrant/0.8.1/) | [Initial](baseline/mcp-server-qdrant.json) | [Retest](retest/mcp-server-qdrant.json) |
| [SQLite 2025.4.25](https://pypi.org/project/mcp-server-sqlite/2025.4.25/) | [Initial](baseline/mcp-server-sqlite.json) | [Retest](retest/mcp-server-sqlite.json) |
| [Obsidian 0.2.3](https://pypi.org/project/mcp-obsidian/0.2.3/) | [Initial](baseline/mcp-obsidian.json) | [Retest](retest/mcp-obsidian.json) |
