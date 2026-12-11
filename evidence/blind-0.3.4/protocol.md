# Pre-registration · 0.3.4 Independent Blind Test

2026-12-05. Before running real samples, freeze `mcp_radar-0.3.4-py3-none-any.whl` and its SHA-256. Rules are not tuned back from blind-test results, and failed samples stay in the denominator.

- **npm bare package names (5)**:
  - `@modelcontextprotocol/server-sequential-thinking`
  - `@modelcontextprotocol/server-gitlab`
  - `@modelcontextprotocol/server-gdrive`
  - `@modelcontextprotocol/server-puppeteer`
  - `@modelcontextprotocol/server-google-maps`
- **PyPI bare package names (2)**:
  - `mcp-server-fetch`
  - `mcp-server-git`
- **Anonymous MCP URLs (3)**:
  - `https://docs.mcp.cloudflare.com/mcp`
  - `https://mcp.deepwiki.com/mcp`
  - `https://mcp.stripe.com`

Each input runs a read-only first audit from an empty temporary directory, checking digests, startup conditions, credential classification (required/optional/unconfirmed) and lists; business tool calls are zero.
