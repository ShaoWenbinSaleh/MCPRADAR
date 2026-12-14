# Benchmark results (2026-12-14, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 18/20 (90%) | 11/18 (61%) (7/18 (38%)) | 8/18 (44%) | 4/18 (22%) | 11/18 (61%) | 14/18 (77%) | 1/18 (5%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-hubspot-mcp-server | 3 | insufficient_evidence | 21 | 1 | 0 | 3 | installation_conditions, static_source | 2.1 |
| npm-negokaz-excel-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 12.2 |
| npm-gongrzhe-server-gmail-autoauth-mcp | 3 | insufficient_evidence | 19 | 1 | 0 | 2 | installation_conditions, static_source | 2.1 |
| npm-perplexity-ai-mcp-server | 3 | insufficient_evidence | 5 | 1 | 0 | 6 | installation_conditions, static_source | 12.4 |
| npm-elastic-mcp-server-elasticsearch | 3 | insufficient_evidence | 4 | 0 | 1 | 8 | installation_conditions, static_source | 2.1 |
| npm-upstash-mcp-server | 3 | insufficient_evidence | 0 | 0 | 2 | 3 | installation_conditions, static_source | 12.3 |
| npm-brightdata-mcp | 3 | insufficient_evidence | 26 | 1 | 0 | 12 | installation_conditions, static_source | 11.2 |
| npm-shopify-dev-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | archive, manifest, package_integrity, static_source | 8.1 |
| npm-translated-lara-mcp | 3 | insufficient_evidence | 22 | 2 | 1 | 9 | installation_conditions, static_source | 12.9 |
| npm-twilio-alpha-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 4.7 |
| npm-currents-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 12.1 |
| npm-mapbox-mcp-server | 3 | review_current | 0 | 0 | 0 | 12 | installation_conditions, static_source | 3.9 |
| npm-railway-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 9.0 |
| npm-cloudflare-mcp-server-cloudflare | 3 | insufficient_evidence | 89 | 0 | 0 | 2 | installation_conditions, static_source | 2.1 |
| npm-linear-mcp-server | 3 | insufficient_evidence | 5 | 1 | 0 | 1 | installation_conditions, static_source | 1.6 |
| npm-hyperbrowser-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 0.9 |
| npm-modelcontextprotocol-server-gitlab | 3 | insufficient_evidence | 9 | 1 | 0 | 2 | installation_conditions, static_source | 1.8 |
| npm-supabase-mcp-server-postgrest | 3 | insufficient_evidence | 0 | 0 | 1 | 0 | installation_conditions, static_source | 8.7 |
| npm-mcp-server-code-runner | 3 | insufficient_evidence | 1 | 0 | 0 | 1 | installation_conditions, static_source | 1.6 |
| npm-modelcontextprotocol-server-brave-search | 3 | insufficient_evidence | 2 | 1 | 0 | 1 | installation_conditions, static_source | 1.8 |
