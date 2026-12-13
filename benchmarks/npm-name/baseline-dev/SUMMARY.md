# Benchmark results (2026-12-13, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found | Startup conditions | Credential variables | Review findings |
|---|---|---|---|---|---|
| npm | 36/36 (100%) | 14/36 (38%) | 16/36 (44%) | 27/36 (75%) | 1/36 (2%) |

| ID | Exit | Action | Tools | Conditions | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|
| npm-modelcontextprotocol-server-filesystem | 3 | insufficient_evidence | 16 | 2 | 0 | installation_conditions, static_source | 9.6 |
| npm-modelcontextprotocol-server-memory | 3 | insufficient_evidence | 9 | 1 | 1 | installation_conditions, static_source | 9.5 |
| npm-modelcontextprotocol-server-sequential-thinking | 3 | insufficient_evidence | 1 | 1 | 2 | installation_conditions, static_source | 9.3 |
| npm-playwright-mcp | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 9.5 |
| npm-notionhq-notion-mcp-server | 3 | insufficient_evidence | 0 | 1 | 11 | installation_conditions, static_source | 10.9 |
| npm-upstash-context7-mcp | 3 | insufficient_evidence | 8 | 4 | 23 | installation_conditions, static_source | 2.6 |
| npm-mcp-remote | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 10.1 |
| npm-firecrawl-mcp | 3 | insufficient_evidence | 79 | 0 | 26 | installation_conditions, static_source | 9.0 |
| npm-tavily-mcp | 3 | insufficient_evidence | 5 | 0 | 3 | installation_conditions, static_source | 1.6 |
| npm-supabase-mcp-server-supabase | 3 | insufficient_evidence | 0 | 0 | 2 | installation_conditions, static_source | 9.4 |
| npm-chrome-devtools-mcp | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 10.7 |
| npm-modelcontextprotocol-server-github | 3 | insufficient_evidence | 26 | 0 | 1 | installation_conditions, static_source | 3.2 |
| npm-modelcontextprotocol-server-postgres | 3 | insufficient_evidence | 1 | 1 | 0 | installation_conditions, static_source | 1.7 |
| npm-modelcontextprotocol-server-slack | 3 | insufficient_evidence | 8 | 1 | 3 | installation_conditions, static_source | 1.6 |
| npm-modelcontextprotocol-server-google-maps | 3 | insufficient_evidence | 0 | 1 | 1 | installation_conditions, static_source | 1.8 |
| npm-modelcontextprotocol-server-redis | 3 | insufficient_evidence | 4 | 0 | 0 | installation_conditions, static_source | 1.6 |
| npm-modelcontextprotocol-server-aws-kb-retrieval | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 1.7 |
| npm-modelcontextprotocol-server-everart | 3 | insufficient_evidence | 0 | 1 | 1 | installation_conditions, static_source | 1.8 |
| npm-browserbasehq-mcp-server-browserbase | 3 | insufficient_evidence | 0 | 0 | 5 | installation_conditions, static_source | 3.1 |
| npm-executeautomation-playwright-mcp-server | 3 | insufficient_evidence | 0 | 1 | 8 | installation_conditions, static_source | 1.8 |
| npm-agentdeskai-browser-tools-mcp | 3 | insufficient_evidence | 24 | 0 | 2 | installation_conditions, serviceAttribution, static_source | 2.4 |
| npm-21st-dev-magic | 3 | insufficient_evidence | 0 | 0 | 4 | installation_conditions, static_source | 8.9 |
| npm-figma-developer-mcp | 3 | insufficient_evidence | 0 | 0 | 2 | installation_conditions, static_source | 9.7 |
| npm-kimtaeyoon83-mcp-server-youtube-transcript | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 1.7 |
| npm-benborla29-mcp-server-mysql | 3 | insufficient_evidence | 0 | 0 | 41 | installation_conditions, static_source | 5.4 |
| npm-mcp-server-kubernetes | 3 | insufficient_evidence | 0 | 3 | 31 | installation_conditions, static_source | 9.2 |
| npm-heroku-mcp-server | 3 | insufficient_evidence | 39 | 0 | 0 | installation_conditions, static_source | 9.6 |
| npm-sentry-mcp-server | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 3.5 |
| npm-stripe-mcp | 3 | insufficient_evidence | 0 | 0 | 1 | installation_conditions, static_source | 8.4 |
| npm-circleci-mcp-server-circleci | 3 | insufficient_evidence | 0 | 1 | 11 | installation_conditions, static_source | 2.2 |
| npm-wonderwhy-er-desktop-commander | 3 | review_current | 0 | 0 | 54 | installation_conditions, static_source | 10.3 |
| npm-mongodb-mcp-server | 3 | insufficient_evidence | 0 | 1 | 0 | installation_conditions, static_source | 8.3 |
| npm-exa-mcp-server | 3 | insufficient_evidence | 9 | 0 | 0 | installation_conditions, static_source | 10.0 |
| npm-neondatabase-mcp-server-neon | 3 | insufficient_evidence | 0 | 0 | 9 | installation_conditions, static_source | 2.3 |
| npm-apify-actors-mcp-server | 3 | insufficient_evidence | 0 | 1 | 8 | installation_conditions, static_source | 11.0 |
| npm-airtable-mcp-server | 3 | insufficient_evidence | 16 | 0 | 3 | installation_conditions, static_source | 1.6 |
