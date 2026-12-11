# Second-batch PyPI Credential Blind Test

The initial run used the fixed scanner archived from the previous batch, SHA-256 `722d7a41fdc8ecbc0189ff7ee5fe3fdebf2f5d622ada73f4fadc102bb4e31b58`. The sample list was registered before reading source. The audit only read wheels; samples were not installed and services were not called. [Protocol](protocol.md) · [Sample SHA-256](samples.json)

## chroma-mcp 0.2.6

Line numbers in the table all refer to chroma_mcp/server.py inside the wheel. The frozen version listed all ten as unconfirmed credentials. The fixed version recognizes argparse taking default values from environment variables, and that command-line values can override the defaults. [Initial](baseline/chroma-mcp.json) · [Retest](retest/chroma-mcp.json)

| Variable | Static reading | Source lines |
|---|---|---|
| CHROMA_API_KEY | Cloud mode requires a key; --api-key can be used instead of the environment variable. The key goes into a request header. | 60–62, 109–125, 649–655 |
| CHROMA_CUSTOM_AUTH_CREDENTIALS | Optional in HTTP mode; the authentication provider and credentials are set only when provided. | 51–53, 83–101 |
| CHROMA_CLIENT_TYPE | Mode selection, default ephemeral. | 38–41, 83, 109 |
| CHROMA_DATA_DIR | Persistent data directory. | 42–44, the persistent branch of get_chroma_client |
| CHROMA_HOST | HTTP mode requires a host, which --host can provide. | 45–47, 83–85, 645–647 |
| CHROMA_PORT | Optional HTTP port. | 48–50, 96–99 |
| CHROMA_TENANT | Cloud mode requires a tenant value, which the CLI can provide. | 54–56, 110–111, 649–651 |
| CHROMA_DATABASE | Cloud mode requires a database name, which the CLI can provide. | 57–59, 112–113, 652–653 |
| CHROMA_SSL | Boolean connection setting. | 63–66, 96–100 |
| CHROMA_DOTENV_PATH | Configuration file path; the command line is re-parsed after loading. | 67–69, 638–642 |

Embedding service providers are implemented by dependency libraries. The release lists the provider classes; third-party account keys or actual permissions were not inferred from them.

## mcp-server-duckdb 1.1.0

The three Python members in the package were checked and no credential environment reads were found. config.py:33–62 defines a required database path, a read-only switch and a connection reuse switch. The credential list is empty in both rounds. [Initial](baseline/mcp-server-duckdb.json) · [Retest](retest/mcp-server-duckdb.json)

## mcp-server-milvus 0.1.1.dev9

After two interrupted downloads, it was downloaded in segments and verified against the PyPI SHA-256, and the initial run used the same frozen scanner as at pre-registration. The MILVUS_TOKEN field at config.py:7–13 is nullable with default None; 16–30 explicitly keep environment and dotenv sources and also accept initialization arguments, CLI and file secrets. server.py:20–24,37–39 turn a missing token into an empty string passed to the client. Whether the deployed database accepts empty credentials was not observed. Missed in the initial run, optional in the retest. MILVUS_URI, MILVUS_DB and SSE are the connection address, database name and transport switch respectively (config.py:8,10–11), and stayed out of the credential list both times. [Initial](baseline/mcp-server-milvus.json) · [Retest](retest/mcp-server-milvus.json)

All three packages completed RECORD verification, and all exit codes are 3. The originally registered name mcp-server-chroma returned HTTP 404 and is kept per the protocol. The first-round independent results and the post-fix same-sample results are archived separately; this batch has no positive example of an unconditionally required environment credential.
