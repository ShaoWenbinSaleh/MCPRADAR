# MCPRADAR 0.3.4 Independent Blind Test

2026-12-05. Before running real samples, `mcp_radar-0.3.4-py3-none-any.whl` was frozen (SHA-256 `f679f0ab0a0147e82933bda9b3ee92d674379129c518b21f8611587ace6579b9`), and first audits were run from empty temporary directories by bare package name or URL. [Pre-registration](protocol.md) · [Freeze digests](freeze.sha256)

## First npm audits (3/5 produced package-specific startup conditions, 5/5 pinned and integrity-verified)

| Input | Pinned version | Tarball SHA-256 | Startup conditions and credential classification from the CLI |
|---|---|---|---|
| `@modelcontextprotocol/server-sequential-thinking` | `2.2.0` | `7179c26a...becd22d` | Detected that `--transport` allows only `stdio, streamable-http`; recorded `MAX_THOUGHT_HISTORY` and `DISABLE_THOUGHT_LOGGING` as `unconfirmed`. [Report](sequential-thinking/report.json) |
| `@modelcontextprotocol/server-gitlab` | `2025.4.25` | `3d443661...fa8342f9` | Detected the required `GITLAB_PERSONAL_ACCESS_TOKEN` and the exit when it is missing; `GITLAB_API_URL` recorded as `unconfirmed`. [Report](gitlab/report.json) |
| `@modelcontextprotocol/server-google-maps` | `0.6.2` | `af047b63...e1370cb` | Detected the required `GOOGLE_MAPS_API_KEY` and the exit when it is missing. [Report](google-maps/report.json) |
| `@modelcontextprotocol/server-gdrive` | `2025.1.14` | `3bba7d39...079017bb` | 0 startup conditions, `partial`; recorded `GDRIVE_CREDENTIALS_PATH` and `GDRIVE_OAUTH_PATH` as `unconfirmed`. [Report](gdrive/report.json) |
| `@modelcontextprotocol/server-puppeteer` | `2025.5.12` | `daa0358a...7bbcee` | 0 startup conditions, `partial`; recorded `PUPPETEER_LAUNCH_OPTIONS`, `ALLOW_DANGEROUS` and `DOCKER_CONTAINER` as `unconfirmed`. [Report](puppeteer/report.json) |

## First PyPI audits (2/2 wheels pinned and passed RECORD verification)

| Input | Pinned version and format | SHA-256 | Result |
|---|---|---|---|
| `mcp-server-fetch` | `2026.11.27` (`wheel`) | `5e7aafb9...82ba4ad` | `installation_conditions: partial`, 0 startup conditions. [Report](pypi-fetch/report.json) |
| `mcp-server-git` | `2026.11.27` (`wheel`) | `8a360969...35a36e3` | `installation_conditions: partial`, 0 startup conditions. [Report](pypi-git/report.json) |

## URL only (1/3 enumerated anonymously, 2/3 kept as insufficient evidence due to access policy)

| URL sample | Result and interpretation |
|---|---|
| `https://mcp.deepwiki.com/mcp` | `use_with_conditions`, enumerated 3 tools (`ask_wiki_question`, `read_wiki_contents`, `read_wiki_structure`), 0 false-positive findings. [Report](deepwiki/report.json) |
| `https://docs.mcp.cloudflare.com/mcp` | Anonymous `initialize` returned HTTP `403` (`insufficient_scope`); kept as `insufficient_evidence`. [Report](cloudflare-docs/report.json) |
| `https://mcp.stripe.com` | Anonymous `initialize` returned HTTP `401` (`authentication_required`); kept as `insufficient_evidence`. [Report](stripe/report.json) |

## Verification boundary

- All 142 automated regression tests pass (7 skipped conditionally for lack of a dedicated VM guest or `tree-sitter-swift`).
- Business tool calls were zero throughout; this round's blind-test results did not feed back into the rules, and failed and missed samples all stay in the denominator.
