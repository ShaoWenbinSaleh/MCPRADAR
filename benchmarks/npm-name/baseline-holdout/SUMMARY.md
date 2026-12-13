# Benchmark results (2026-12-13, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found | Startup conditions | Credential variables | Review findings |
|---|---|---|---|---|---|
| npm | 18/20 (90%) | 4/18 (22%) | 6/18 (33%) | 13/18 (72%) | 1/18 (5%) |

| ID | Exit | Action | Tools | Conditions | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|
| npm-hubspot-mcp-server | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 1.8 |
| npm-negokaz-excel-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 6.5 |
| npm-gongrzhe-server-gmail-autoauth-mcp | 3 | insufficient_evidence | 0 | 1 | 2 | installation_conditions, static_source | 2.0 |
| npm-perplexity-ai-mcp-server | 3 | insufficient_evidence | 5 | 1 | 6 | installation_conditions, static_source | 11.0 |
| npm-elastic-mcp-server-elasticsearch | 3 | insufficient_evidence | 4 | 0 | 9 | installation_conditions, static_source | 2.0 |
| npm-upstash-mcp-server | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 11.5 |
| npm-brightdata-mcp | 3 | insufficient_evidence | 0 | 1 | 12 | installation_conditions, static_source | 10.1 |
| npm-shopify-dev-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | archive, manifest, package_integrity, static_source | 8.1 |
| npm-translated-lara-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 18.0 |
| npm-twilio-alpha-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 2.6 |
| npm-currents-mcp | 3 | insufficient_evidence | 0 | 0 | 4 | installation_conditions, static_source | 9.4 |
| npm-mapbox-mcp-server | 3 | review_current | 0 | 0 | 12 | installation_conditions, static_source | 3.3 |
| npm-railway-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 9.0 |
| npm-cloudflare-mcp-server-cloudflare | 3 | insufficient_evidence | 0 | 0 | 2 | installation_conditions, static_source | 2.1 |
| npm-linear-mcp-server | 3 | insufficient_evidence | 0 | 1 | 1 | installation_conditions, static_source | 1.5 |
| npm-hyperbrowser-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | acquisition, archive, manifest, package_integrity, static_source | 0.8 |
| npm-modelcontextprotocol-server-gitlab | 3 | insufficient_evidence | 9 | 1 | 2 | installation_conditions, static_source | 1.6 |
| npm-supabase-mcp-server-postgrest | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 8.9 |
| npm-mcp-server-code-runner | 3 | insufficient_evidence | 1 | 0 | 1 | installation_conditions, static_source | 1.4 |
| npm-modelcontextprotocol-server-brave-search | 3 | insufficient_evidence | 0 | 1 | 1 | installation_conditions, static_source | 1.7 |
