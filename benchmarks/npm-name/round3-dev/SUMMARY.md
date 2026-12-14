# Benchmark results (2026-12-14, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 36/36 (100%) | 28/36 (77%) (18/36 (50%)) | 20/36 (55%) | 12/36 (33%) | 26/36 (72%) | 29/36 (80%) | 1/36 (2%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-modelcontextprotocol-server-filesystem | 3 | insufficient_evidence | 16 | 2 | 1 | 0 | installation_conditions, static_source | 10.2 |
| npm-modelcontextprotocol-server-memory | 3 | insufficient_evidence | 9 | 1 | 0 | 1 | installation_conditions, static_source | 9.5 |
| npm-modelcontextprotocol-server-sequential-thinking | 3 | insufficient_evidence | 1 | 1 | 0 | 2 | installation_conditions, static_source | 9.1 |
| npm-playwright-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 9.4 |
| npm-notionhq-notion-mcp-server | 3 | insufficient_evidence | 0 | 1 | 3 | 11 | installation_conditions, static_source | 12.8 |
| npm-upstash-context7-mcp | 3 | insufficient_evidence | 8 | 4 | 0 | 23 | installation_conditions, static_source | 2.4 |
| npm-mcp-remote | 3 | insufficient_evidence | 0 | 1 | 0 | 5 | installation_conditions, static_source | 12.1 |
| npm-firecrawl-mcp | 3 | insufficient_evidence | 81 | 0 | 1 | 25 | installation_conditions, static_source | 10.4 |
| npm-tavily-mcp | 3 | insufficient_evidence | 5 | 0 | 0 | 3 | installation_conditions, static_source | 1.5 |
| npm-supabase-mcp-server-supabase | 3 | insufficient_evidence | 0 | 0 | 3 | 2 | installation_conditions, static_source | 10.6 |
| npm-chrome-devtools-mcp | 3 | insufficient_evidence | 68 | 1 | 5 | 5 | installation_conditions, serviceAttribution, static_source | 18.3 |
| npm-modelcontextprotocol-server-github | 3 | insufficient_evidence | 26 | 0 | 0 | 1 | installation_conditions, static_source | 1.8 |
| npm-modelcontextprotocol-server-postgres | 3 | insufficient_evidence | 1 | 1 | 0 | 0 | installation_conditions, static_source | 1.8 |
| npm-modelcontextprotocol-server-slack | 3 | insufficient_evidence | 8 | 1 | 0 | 3 | installation_conditions, static_source | 1.7 |
| npm-modelcontextprotocol-server-google-maps | 3 | insufficient_evidence | 7 | 1 | 0 | 1 | installation_conditions, static_source | 1.9 |
| npm-modelcontextprotocol-server-redis | 3 | insufficient_evidence | 4 | 0 | 1 | 0 | installation_conditions, static_source | 1.8 |
| npm-modelcontextprotocol-server-aws-kb-retrieval | 3 | insufficient_evidence | 1 | 0 | 0 | 3 | installation_conditions, static_source | 1.6 |
| npm-modelcontextprotocol-server-everart | 3 | insufficient_evidence | 1 | 1 | 0 | 1 | installation_conditions, static_source | 1.5 |
| npm-browserbasehq-mcp-server-browserbase | 3 | insufficient_evidence | 9 | 0 | 3 | 5 | installation_conditions, static_source | 2.6 |
| npm-executeautomation-playwright-mcp-server | 3 | insufficient_evidence | 33 | 1 | 0 | 8 | installation_conditions, static_source | 1.9 |
| npm-agentdeskai-browser-tools-mcp | 3 | insufficient_evidence | 24 | 0 | 3 | 2 | installation_conditions, serviceAttribution, static_source | 2.2 |
| npm-21st-dev-magic | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 10.1 |
| npm-figma-developer-mcp | 3 | insufficient_evidence | 2 | 0 | 0 | 2 | installation_conditions, static_source | 11.5 |
| npm-kimtaeyoon83-mcp-server-youtube-transcript | 3 | insufficient_evidence | 1 | 0 | 0 | 0 | installation_conditions, static_source | 1.6 |
| npm-benborla29-mcp-server-mysql | 3 | insufficient_evidence | 1 | 0 | 5 | 36 | installation_conditions, static_source | 7.6 |
| npm-mcp-server-kubernetes | 3 | insufficient_evidence | 25 | 3 | 6 | 24 | installation_conditions, static_source | 10.7 |
| npm-heroku-mcp-server | 3 | insufficient_evidence | 39 | 0 | 0 | 0 | installation_conditions, static_source | 10.4 |
| npm-sentry-mcp-server | 3 | insufficient_evidence | 83 | 1 | 0 | 59 | installation_conditions, static_source | 11.9 |
| npm-stripe-mcp | 3 | insufficient_evidence | 0 | 1 | 0 | 1 | installation_conditions, static_source | 10.2 |
| npm-circleci-mcp-server-circleci | 3 | insufficient_evidence | 13 | 1 | 3 | 8 | installation_conditions, static_source | 2.4 |
| npm-wonderwhy-er-desktop-commander | 3 | review_current | 25 | 0 | 0 | 54 | installation_conditions, serviceAttribution, static_source | 12.4 |
| npm-mongodb-mcp-server | 3 | insufficient_evidence | 0 | 1 | 0 | 0 | installation_conditions, static_source | 8.8 |
| npm-exa-mcp-server | 3 | insufficient_evidence | 9 | 1 | 0 | 2 | installation_conditions, static_source | 11.7 |
| npm-neondatabase-mcp-server-neon | 3 | insufficient_evidence | 23 | 1 | 0 | 9 | installation_conditions, static_source | 2.1 |
| npm-apify-actors-mcp-server | 3 | insufficient_evidence | 0 | 1 | 1 | 8 | installation_conditions, static_source | 13.0 |
| npm-airtable-mcp-server | 3 | insufficient_evidence | 16 | 0 | 0 | 3 | installation_conditions, static_source | 1.8 |
