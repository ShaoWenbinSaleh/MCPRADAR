# Benchmark results (2026-12-14, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found (traced) | Startup conditions | Declared switches | Either | Credential variables | Review findings |
|---|---|---|---|---|---|---|---|
| npm | 36/36 (100%) | 26/36 (72%) (18/36 (50%)) | 19/36 (52%) | 12/36 (33%) | 25/36 (69%) | 29/36 (80%) | 1/36 (2%) |

| ID | Exit | Action | Tools | Conditions | Switches | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|---|
| npm-modelcontextprotocol-server-filesystem | 3 | insufficient_evidence | 16 | 2 | 1 | 0 | installation_conditions, static_source | 17.9 |
| npm-modelcontextprotocol-server-memory | 3 | insufficient_evidence | 9 | 1 | 0 | 1 | installation_conditions, static_source | 18.3 |
| npm-modelcontextprotocol-server-sequential-thinking | 3 | insufficient_evidence | 1 | 1 | 0 | 2 | installation_conditions, static_source | 22.9 |
| npm-playwright-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 0 | installation_conditions, static_source | 22.7 |
| npm-notionhq-notion-mcp-server | 3 | insufficient_evidence | 0 | 1 | 3 | 11 | installation_conditions, static_source | 20.7 |
| npm-upstash-context7-mcp | 3 | insufficient_evidence | 8 | 4 | 0 | 23 | installation_conditions, static_source | 7.9 |
| npm-mcp-remote | 3 | insufficient_evidence | 0 | 1 | 0 | 5 | installation_conditions, static_source | 22.7 |
| npm-firecrawl-mcp | 3 | insufficient_evidence | 81 | 0 | 1 | 25 | installation_conditions, static_source | 27.0 |
| npm-tavily-mcp | 3 | insufficient_evidence | 5 | 0 | 0 | 3 | installation_conditions, static_source | 5.8 |
| npm-supabase-mcp-server-supabase | 3 | insufficient_evidence | 0 | 0 | 3 | 2 | installation_conditions, static_source | 31.2 |
| npm-chrome-devtools-mcp | 3 | insufficient_evidence | 0 | 1 | 5 | 5 | installation_conditions, static_source | 23.9 |
| npm-modelcontextprotocol-server-github | 3 | insufficient_evidence | 26 | 0 | 0 | 1 | installation_conditions, static_source | 3.9 |
| npm-modelcontextprotocol-server-postgres | 3 | insufficient_evidence | 1 | 1 | 0 | 0 | installation_conditions, static_source | 1.7 |
| npm-modelcontextprotocol-server-slack | 3 | insufficient_evidence | 8 | 1 | 0 | 3 | installation_conditions, static_source | 2.8 |
| npm-modelcontextprotocol-server-google-maps | 3 | insufficient_evidence | 7 | 1 | 0 | 1 | installation_conditions, static_source | 3.9 |
| npm-modelcontextprotocol-server-redis | 3 | insufficient_evidence | 4 | 0 | 1 | 0 | installation_conditions, static_source | 3.8 |
| npm-modelcontextprotocol-server-aws-kb-retrieval | 3 | insufficient_evidence | 1 | 0 | 0 | 3 | installation_conditions, static_source | 6.9 |
| npm-modelcontextprotocol-server-everart | 3 | insufficient_evidence | 1 | 1 | 0 | 1 | installation_conditions, static_source | 2.4 |
| npm-browserbasehq-mcp-server-browserbase | 3 | insufficient_evidence | 9 | 0 | 3 | 5 | installation_conditions, static_source | 7.4 |
| npm-executeautomation-playwright-mcp-server | 3 | insufficient_evidence | 33 | 1 | 0 | 8 | installation_conditions, static_source | 3.4 |
| npm-agentdeskai-browser-tools-mcp | 3 | insufficient_evidence | 24 | 0 | 3 | 2 | installation_conditions, serviceAttribution, static_source | 3.3 |
| npm-21st-dev-magic | 3 | insufficient_evidence | 0 | 0 | 0 | 4 | installation_conditions, static_source | 18.0 |
| npm-figma-developer-mcp | 3 | insufficient_evidence | 1 | 0 | 0 | 2 | installation_conditions, static_source | 18.9 |
| npm-kimtaeyoon83-mcp-server-youtube-transcript | 3 | insufficient_evidence | 1 | 0 | 0 | 0 | installation_conditions, static_source | 3.4 |
| npm-benborla29-mcp-server-mysql | 3 | insufficient_evidence | 1 | 0 | 5 | 36 | installation_conditions, static_source | 48.3 |
| npm-mcp-server-kubernetes | 3 | insufficient_evidence | 25 | 3 | 6 | 24 | installation_conditions, static_source | 15.3 |
| npm-heroku-mcp-server | 3 | insufficient_evidence | 39 | 0 | 0 | 0 | installation_conditions, static_source | 18.5 |
| npm-sentry-mcp-server | 3 | insufficient_evidence | 0 | 1 | 0 | 59 | installation_conditions, static_source | 8.9 |
| npm-stripe-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | 1 | installation_conditions, static_source | 18.5 |
| npm-circleci-mcp-server-circleci | 3 | insufficient_evidence | 13 | 1 | 3 | 8 | installation_conditions, static_source | 3.4 |
| npm-wonderwhy-er-desktop-commander | 3 | review_current | 25 | 0 | 0 | 54 | installation_conditions, serviceAttribution, static_source | 22.5 |
| npm-mongodb-mcp-server | 3 | insufficient_evidence | 0 | 1 | 0 | 0 | installation_conditions, static_source | 18.4 |
| npm-exa-mcp-server | 3 | insufficient_evidence | 9 | 1 | 0 | 2 | installation_conditions, static_source | 24.8 |
| npm-neondatabase-mcp-server-neon | 3 | insufficient_evidence | 23 | 1 | 0 | 9 | installation_conditions, static_source | 7.5 |
| npm-apify-actors-mcp-server | 3 | insufficient_evidence | 0 | 1 | 1 | 8 | installation_conditions, static_source | 25.4 |
| npm-airtable-mcp-server | 3 | insufficient_evidence | 16 | 0 | 0 | 3 | installation_conditions, static_source | 2.9 |
