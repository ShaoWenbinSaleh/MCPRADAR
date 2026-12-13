# Benchmark results (2026-12-13, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 29/29 (100%) | 14/29 (48%) (9/29 (31%)) | 6/29 (20%) | 5/29 (17%) | 8/29 (27%) | 19/29 (65%) | 1/29 (3%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-browsermcp-mcp | 3 | insufficient_evidence | 1 | 0 | 0 | 0 | installation_conditions, static_source | 6.2 |
| npm-mcp-server-sqlite-npx | 3 | insufficient_evidence | 10 | 0 | 0 | 0 | installation_conditions, static_source | 3.1 |
| npm-kazuph-mcp-taskmanager | 3 | insufficient_evidence | 10 | 0 | 0 | 1 | installation_conditions, static_source | 2.6 |
| npm-executeautomation-database-server | 3 | insufficient_evidence | 10 | 0 | 2 | 0 | installation_conditions, static_source | 4.8 |
| npm-pinecone-database-mcp | 3 | insufficient_evidence | 1 | 0 | 0 | 1 | installation_conditions, static_source | 19.8 |
| npm-zereight-mcp-gitlab | 3 | insufficient_evidence | 256 | 0 | 0 | 21 | installation_conditions, serviceAttribution, static_source | 20.0 |
| npm-raygun-io-mcp-server-raygun | 3 | insufficient_evidence | 0 | 1 | 1 | 1 | installation_conditions, static_source | 4.4 |
| npm-paddle-paddle-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 3 | installation_conditions, static_source | 14.3 |
| npm-contentful-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 1 | installation_conditions, static_source | 3.3 |
| npm-mondaydotcomorg-monday-api-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 17.1 |
| npm-jetbrains-mcp-proxy | 3 | insufficient_evidence | 0 | 0 | 0 | 3 | installation_conditions, static_source | 16.7 |
| npm-postman-postman-mcp-server | 3 | review_current | 0 | 0 | 0 | 1 | installation_conditions, static_source | 18.2 |
| npm-launchdarkly-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 21.5 |
| npm-dynatrace-oss-dynatrace-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 18.5 |
| npm-gleanwork-local-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 3 | installation_conditions, static_source | 3.0 |
| npm-tokenizin-mcp-npx-fetch | 3 | insufficient_evidence | 4 | 0 | 0 | 0 | installation_conditions, static_source | 3.3 |
| npm-octopusdeploy-mcp-server | 3 | insufficient_evidence | 30 | 0 | 3 | 2 | installation_conditions, static_source | 18.4 |
| npm-netlify-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 31.5 |
| npm-auth0-auth0-mcp-server | 3 | insufficient_evidence | 23 | 1 | 4 | 6 | installation_conditions, static_source | 11.0 |
| npm-agentql-mcp | 3 | insufficient_evidence | 1 | 1 | 0 | 1 | installation_conditions, static_source | 24.4 |
| npm-browserstack-mcp-server | 3 | insufficient_evidence | 55 | 2 | 0 | 18 | installation_conditions, static_source | 24.4 |
| npm-wix-mcp | 3 | insufficient_evidence | 86 | 0 | 0 | 0 | installation_conditions, static_source | 28.2 |
| npm-pulumi-mcp-server | 3 | insufficient_evidence | 0 | 1 | 1 | 7 | installation_conditions, static_source | 5.9 |
| npm-chargebee-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 4.4 |
| npm-obsidian-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 11.1 |
| npm-cyanheads-git-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 2 | installation_conditions, static_source | 7.0 |
| npm-sanity-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 3.9 |
| npm-mcp-server-giphy | 3 | insufficient_evidence | 3 | 0 | 0 | 1 | installation_conditions, static_source | 2.5 |
| npm-vectorize-io-vectorize-mcp-server | 3 | insufficient_evidence | 3 | 1 | 0 | 3 | installation_conditions, static_source | 4.0 |
