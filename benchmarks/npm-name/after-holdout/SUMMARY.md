# Benchmark results (2026-12-13, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 18/20 (90%) | 11/18 (61%) (7/18 (38%)) | 6/18 (33%) | 3/18 (16%) | 9/18 (50%) | 13/18 (72%) | 1/18 (5%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-hubspot-mcp-server | 3 | insufficient_evidence | 21 | 0 | 0 | 3 | installation_conditions, static_source | 1.7 |
| npm-negokaz-excel-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 8.6 |
| npm-gongrzhe-server-gmail-autoauth-mcp | 3 | insufficient_evidence | 19 | 1 | 0 | 2 | installation_conditions, static_source | 1.7 |
| npm-perplexity-ai-mcp-server | 3 | insufficient_evidence | 5 | 1 | 0 | 6 | installation_conditions, static_source | 9.7 |
| npm-elastic-mcp-server-elasticsearch | 3 | insufficient_evidence | 4 | 0 | 1 | 8 | installation_conditions, static_source | 1.8 |
| npm-upstash-mcp-server | 3 | insufficient_evidence | 0 | 0 | 2 | 3 | installation_conditions, static_source | 9.5 |
| npm-brightdata-mcp | 3 | insufficient_evidence | 26 | 1 | 0 | 12 | installation_conditions, static_source | 8.9 |
| npm-shopify-dev-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | archive, manifest, package_integrity, static_source | 7.5 |
| npm-translated-lara-mcp | 3 | insufficient_evidence | 22 | 0 | 0 | 0 | installation_conditions, static_source | 11.6 |
| npm-twilio-alpha-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 4.2 |
| npm-currents-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 9.9 |
| npm-mapbox-mcp-server | 3 | review_current | 0 | 0 | 0 | 12 | installation_conditions, static_source | 3.3 |
| npm-railway-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 7.8 |
| npm-cloudflare-mcp-server-cloudflare | 3 | insufficient_evidence | 89 | 0 | 0 | 2 | installation_conditions, static_source | 1.9 |
| npm-linear-mcp-server | 3 | insufficient_evidence | 5 | 1 | 0 | 1 | installation_conditions, static_source | 1.4 |
| npm-hyperbrowser-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 0.8 |
| npm-modelcontextprotocol-server-gitlab | 3 | insufficient_evidence | 9 | 1 | 0 | 2 | installation_conditions, static_source | 1.7 |
| npm-supabase-mcp-server-postgrest | 3 | insufficient_evidence | 0 | 0 | 1 | 0 | installation_conditions, static_source | 8.4 |
| npm-mcp-server-code-runner | 3 | insufficient_evidence | 1 | 0 | 0 | 1 | installation_conditions, static_source | 1.4 |
| npm-modelcontextprotocol-server-brave-search | 3 | insufficient_evidence | 2 | 1 | 0 | 1 | installation_conditions, static_source | 1.6 |
