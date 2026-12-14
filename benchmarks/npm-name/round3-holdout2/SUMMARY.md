# Benchmark results (2026-12-14, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 29/29 (100%) | 20/29 (68%) (10/29 (34%)) | 8/29 (27%) | 5/29 (17%) | 10/29 (34%) | 19/29 (65%) | 1/29 (3%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-browsermcp-mcp | 3 | insufficient_evidence | 1 | 0 | 0 | 0 | installation_conditions, static_source | 2.3 |
| npm-mcp-server-sqlite-npx | 3 | insufficient_evidence | 10 | 0 | 0 | 0 | installation_conditions, static_source | 1.7 |
| npm-kazuph-mcp-taskmanager | 3 | insufficient_evidence | 10 | 0 | 0 | 1 | installation_conditions, static_source | 2.0 |
| npm-executeautomation-database-server | 3 | insufficient_evidence | 10 | 0 | 2 | 0 | installation_conditions, static_source | 2.0 |
| npm-pinecone-database-mcp | 3 | insufficient_evidence | 1 | 0 | 0 | 1 | installation_conditions, static_source | 9.0 |
| npm-zereight-mcp-gitlab | 3 | insufficient_evidence | 256 | 0 | 0 | 21 | installation_conditions, serviceAttribution, static_source | 11.7 |
| npm-raygun-io-mcp-server-raygun | 3 | insufficient_evidence | 32 | 1 | 1 | 1 | installation_conditions, static_source | 2.0 |
| npm-paddle-paddle-mcp | 3 | insufficient_evidence | 90 | 1 | 0 | 3 | installation_conditions, static_source | 9.3 |
| npm-contentful-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 1 | installation_conditions, static_source | 2.1 |
| npm-mondaydotcomorg-monday-api-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 8.6 |
| npm-jetbrains-mcp-proxy | 3 | insufficient_evidence | 0 | 0 | 0 | 3 | installation_conditions, static_source | 8.6 |
| npm-postman-postman-mcp-server | 3 | review_current | 244 | 0 | 0 | 1 | installation_conditions, static_source | 9.5 |
| npm-launchdarkly-mcp-server | 3 | insufficient_evidence | 30 | 0 | 0 | 4 | installation_conditions, static_source | 15.2 |
| npm-dynatrace-oss-dynatrace-mcp-server | 3 | insufficient_evidence | 17 | 0 | 0 | 0 | installation_conditions, static_source | 11.6 |
| npm-gleanwork-local-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 3 | installation_conditions, static_source | 1.8 |
| npm-tokenizin-mcp-npx-fetch | 3 | insufficient_evidence | 4 | 0 | 0 | 0 | installation_conditions, static_source | 1.8 |
| npm-octopusdeploy-mcp-server | 3 | insufficient_evidence | 30 | 0 | 3 | 2 | installation_conditions, static_source | 11.2 |
| npm-netlify-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 9.0 |
| npm-auth0-auth0-mcp-server | 3 | insufficient_evidence | 23 | 1 | 4 | 6 | installation_conditions, static_source | 11.8 |
| npm-agentql-mcp | 3 | insufficient_evidence | 1 | 1 | 0 | 1 | installation_conditions, static_source | 8.9 |
| npm-browserstack-mcp-server | 3 | insufficient_evidence | 55 | 2 | 0 | 18 | installation_conditions, static_source | 12.3 |
| npm-wix-mcp | 3 | insufficient_evidence | 106 | 0 | 0 | 0 | installation_conditions, static_source | 7.8 |
| npm-pulumi-mcp-server | 3 | insufficient_evidence | 0 | 1 | 1 | 7 | installation_conditions, static_source | 2.0 |
| npm-chargebee-mcp | 3 | insufficient_evidence | 2 | 0 | 0 | 0 | installation_conditions, static_source | 1.8 |
| npm-obsidian-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 2.6 |
| npm-cyanheads-git-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 2 | installation_conditions, static_source | 3.1 |
| npm-sanity-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 1.9 |
| npm-mcp-server-giphy | 3 | insufficient_evidence | 3 | 1 | 0 | 1 | installation_conditions, static_source | 1.7 |
| npm-vectorize-io-vectorize-mcp-server | 3 | insufficient_evidence | 3 | 1 | 0 | 3 | installation_conditions, static_source | 1.8 |
