# MCPRADAR 0.3.5 Pre-registered Verification and Independent Blind Test Plan

- Frozen version: `mcp_radar-0.3.5-py3-none-any.whl` (see `freeze.sha256`)
- Method: install the frozen wheel into an independent temporary virtual environment outside the repository, and from an empty temporary directory pass only the bare package name or URL to run a first audit. Zero business tool calls; results do not feed back into the rules; failed and missed samples all stay in the denominator.

## 1. Retest of known zero-condition samples (regression verification)

- npm: `@modelcontextprotocol/server-gdrive`, `@modelcontextprotocol/server-puppeteer`
- PyPI: `mcp-server-fetch`, `mcp-server-git`

## 2. Independent blind test of new samples not used for rule tuning

- npm: `@modelcontextprotocol/server-everything`, `@modelcontextprotocol/server-brave-search`
- PyPI: `mcp-server-time`
- URL: `https://remote.mcpservers.org/fetch/mcp`, `https://gitmcp.io/modelcontextprotocol/servers`
