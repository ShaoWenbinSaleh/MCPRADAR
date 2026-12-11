# Sixth-batch PyPI Credential Classification Blind Test

First the workspace build was frozen, then three pre-registered names were fetched. These three distribution names were not found in historical material; the earlier mcp-server-tavily is a different name that returned 404. This time mcp-server-tmdb returned 404. The two wheels obtained both passed PyPI SHA-256 and RECORD verification; only the releases were read, and samples were not installed and services were not called. [List](packages.txt) · [Freeze digests](frozen.sha256) · [Versions and hashes](samples.json) · [Initial](baseline/) · [Same-byte retest](retest/)

| Release and entry | Source basis in the wheel | Frozen → fixed version |
|---|---|---|
| mcp-server-sentry 2025.1.14 / CLI | The Click option at server.py:262–268 is required=True, with --auth-token and SENTRY_TOKEN as interchangeable sources; 149 and 161 use it for the Bearer request header. MCP_SENTRY_AUTH_TOKEN at 153 appears only in an error message. | Both times SENTRY_TOKEN is correctly listed as optional with at least one source required, and the name in the error text is not falsely reported |
| mcp-tavily 0.1.10 / package entry | __main__.py imports and calls main; __init__.py:7–12 import os inside the function and load dotenv; 17–30 take --api-key first, then TAVILY_API_KEY. When both are empty it calls parser.error; server.py:129 passes the chosen value to the client. | Missed → environment source optional, noting that --api-key can substitute and the startup condition |
| Same package / running the server module directly | The __main__ branch at the end of server.py reads TAVILY_API_KEY at 425–429 and raises when there is no non-empty value. | Missed → this entry's condition requiring the environment credential listed separately |

These two packages cover the case where authentication material is required at startup but the way it is supplied changes with the entry point. Whether the remote accepts invalid keys, account permissions and runtime requests were not verified.
