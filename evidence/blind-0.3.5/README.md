# MCPRADAR 0.3.5 Regression Verification and Independent Blind Test

2026-12-07. Before running real samples, `mcp_radar-0.3.5-py3-none-any.whl` was frozen (SHA-256 `361583a1becaa31ccf40801cc3ca3cb5ce6309302bbab1137973b3666bcd50cf`), installed into an independent temporary virtual environment outside the repository, and first audits were run from empty temporary directories by bare package name or URL. [Pre-registration](protocol.md) · [Freeze digests](freeze.sha256)

## 1. Retest of known zero-condition samples (4/4 produced package-specific startup conditions)

| Input | Pinned version and format | Digest (SHA-256) | Startup conditions and credential classification from 0.3.5 |
|---|---|---|---|
| `@modelcontextprotocol/server-gdrive` | `2025.1.14` (`npm`) | `3bba7d39...079017bb` | 1: a credentials file exists at the default path, or `GDRIVE_CREDENTIALS_PATH` points to an existing file; `GDRIVE_CREDENTIALS_PATH` recorded as `optional`, `GDRIVE_OAUTH_PATH` as `unconfirmed`. [Report](gdrive/report.json) |
| `@modelcontextprotocol/server-puppeteer` | `2025.5.12` (`npm`) | `daa0358a...7bbcee` | 1: set `ALLOW_DANGEROUS=true` only when deliberately overriding the default safety check; `PUPPETEER_LAUNCH_OPTIONS`, `ALLOW_DANGEROUS` and `DOCKER_CONTAINER` recorded as `unconfirmed`. [Report](puppeteer/report.json) |
| `mcp-server-fetch` | `2026.12.5` (`wheel`) | `6832c951...d60ecae` | 4: `--ignore-robots-txt`, `--allow-private-ips`, `--allowed-hosts`, `--transport` (`stdio, streamable-http`); `FETCH_TIMEOUT_MS` recorded as `unconfirmed`. [Report](pypi-fetch/report.json) |
| `mcp-server-git` | `2026.12.5` (`wheel`) | `65ef7dcf...3e39329` | 2: `--repository` limits repository scope, `--transport` (`stdio, streamable-http`); `GIT_CONFIG_COUNT` recorded as `unconfirmed`. [Report](pypi-git/report.json) |

## 2. Independent blind test of new samples not used for rule tuning (3/3 packages produced startup conditions)

| Kind | Input | Pinned version and format | Digest / status | Result and notes |
|---|---|---|---|---|
| npm | `@modelcontextprotocol/server-everything` | `2.4.1` (`npm`) | `e7fc63b2...892625` | 1: positional argument defaults to `stdio`, options `stdio, sse, streamableHttp`. [Report](everything/report.json) |
| npm | `@modelcontextprotocol/server-brave-search` | `0.6.2` (`npm`) | `91733a4e...ac40f85` | 1: required `BRAVE_API_KEY` (`required`, `tokenScope: unknown`). [Report](brave-search/report.json) |
| PyPI | `mcp-server-time` | `2026.12.5` (`wheel`) | `32a9f59b...5ada40b` | 1: `--transport` options `stdio, streamable-http`. [Report](pypi-time/report.json) |
| URL | `https://gitmcp.io/modelcontextprotocol/servers` | — | HTTP `403` (`insufficient_scope`) | Kept as `insufficient_evidence` due to access policy. [Report](gitmcp-servers/report.json) |
| URL | `https://remote.mcpservers.org/fetch/mcp` | — | `connection_failed` | Connection failed; kept as `insufficient_evidence`. [Report](remote-fetch/report.json) |

## Verification boundary

- Of all 145 automated tests, 138 pass and 7 are skipped conditionally (no dedicated QEMU/Tart host runtime, no external signed PE sample, and no `tree-sitter-swift` in the offline cache).
- Business tool calls were zero throughout; failed and missed URL samples all stay in the denominator.
