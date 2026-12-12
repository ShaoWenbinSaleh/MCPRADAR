# Benchmark results (2026-12-12, mcp-radar 0.3.5)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found | Startup conditions | Credential variables | Review findings |
|---|---|---|---|---|---|
| endpoint | 4/7 (57%) | 4/4 (100%) | 0/4 (0%) | 0/4 (0%) | 1/4 (25%) |
| npm | 12/12 (100%) | 7/12 (58%) | 8/12 (66%) | 9/12 (75%) | 0/12 (0%) |
| oci | 4/4 (100%) | 3/4 (75%) | 0/4 (0%) | 0/4 (0%) | 0/4 (0%) |
| pypi | 7/7 (100%) | 6/7 (85%) | 4/7 (57%) | 6/7 (85%) | 0/7 (0%) |

| ID | Exit | Action | Tools | Conditions | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|
| npm-filesystem | 3 | insufficient_evidence | 16 | 2 | 0 | installation_conditions, static_source | 14.0 |
| npm-memory | 3 | insufficient_evidence | 9 | 1 | 1 | installation_conditions, static_source | 13.9 |
| npm-everything | 3 | insufficient_evidence | 24 | 1 | 0 | installation_conditions, static_source | 13.5 |
| npm-sequential-thinking | 3 | insufficient_evidence | 1 | 1 | 2 | installation_conditions, static_source | 13.4 |
| npm-playwright | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 12.4 |
| npm-notion | 3 | insufficient_evidence | 0 | 1 | 11 | installation_conditions, static_source | 15.1 |
| npm-context7 | 3 | insufficient_evidence | 8 | 4 | 23 | installation_conditions, static_source | 2.6 |
| npm-mcp-remote | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 15.0 |
| npm-firecrawl | 3 | insufficient_evidence | 79 | 0 | 26 | installation_conditions, static_source | 13.8 |
| npm-tavily | 3 | insufficient_evidence | 5 | 0 | 3 | installation_conditions, static_source | 2.2 |
| npm-supabase | 3 | insufficient_evidence | 0 | 0 | 2 | installation_conditions, static_source | 14.1 |
| npm-chrome-devtools | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 15.0 |
| pypi-fetch | 3 | insufficient_evidence | 1 | 4 | 4 | installation_conditions, static_source | 3.0 |
| pypi-git | 3 | insufficient_evidence | 14 | 2 | 1 | installation_conditions, static_source | 2.7 |
| pypi-time | 3 | insufficient_evidence | 3 | 1 | 0 | installation_conditions, static_source | 2.4 |
| pypi-qdrant | 3 | insufficient_evidence | 2 | 1 | 1 | installation_conditions, static_source | 2.4 |
| pypi-arxiv | 3 | insufficient_evidence | 19 | 0 | 1 | installation_conditions, static_source | 3.4 |
| pypi-markitdown | 3 | insufficient_evidence | 1 | 0 | 1 | installation_conditions, static_source | 2.1 |
| pypi-mcp-proxy | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 2.7 |
| oci-fetch | 3 | insufficient_evidence | 1 | 0 | 0 | component_analysis, static_source | 60.3 |
| oci-time | 3 | insufficient_evidence | 2 | 0 | 0 | component_analysis, static_source | 63.6 |
| oci-git | 3 | insufficient_evidence | 12 | 0 | 0 | component_analysis, static_source | 69.7 |
| oci-github | 3 | insufficient_evidence | 0 | 0 | 0 | component_analysis, static_source | 94.4 |
| url-deepwiki | 0 | use_with_conditions | 3 | 0 | 0 | - | 8.5 |
| url-context7 | 0 | review_current | 2 | 0 | 0 | - | 6.8 |
| url-microsoft-learn | 0 | use_with_conditions | 3 | 0 | 0 | - | 8.8 |
| url-huggingface | 0 | use_with_conditions | 3 | 0 | 0 | - | 5.9 |
| url-gitmcp | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.2 |
| url-notion | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.3 |
| url-linear | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.2 |
