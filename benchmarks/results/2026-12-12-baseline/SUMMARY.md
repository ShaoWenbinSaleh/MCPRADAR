# Benchmark results (2026-12-12, mcp-radar 0.3.5, before the tool-name fixes)

Yield = share of entries where the audit produced that kind of evidence. It is not an accuracy or risk-detection rate.

| Kind | Acquired | Tools found | Startup conditions | Credential variables | Review findings |
|---|---|---|---|---|---|
| endpoint | 4/7 (57%) | 4/4 (100%) | 0/4 (0%) | 0/4 (0%) | 1/4 (25%) |
| npm | 12/12 (100%) | 3/12 (25%) | 8/12 (66%) | 8/12 (66%) | 0/12 (0%) |
| oci | 4/4 (100%) | 1/4 (25%) | 0/4 (0%) | 0/4 (0%) | 0/4 (0%) |
| pypi | 7/7 (100%) | 2/7 (28%) | 4/7 (57%) | 6/7 (85%) | 0/7 (0%) |

| ID | Exit | Action | Tools | Conditions | Credentials | Incomplete checks | Seconds |
|---|---|---|---|---|---|---|---|
| npm-filesystem | 3 | insufficient_evidence | 16 | 2 | 0 | installation_conditions, static_source | 14.1 |
| npm-memory | 3 | insufficient_evidence | 9 | 1 | 1 | installation_conditions, static_source | 14.2 |
| npm-everything | 3 | insufficient_evidence | 0 | 1 | 0 | installation_conditions, static_source | 14.1 |
| npm-sequential-thinking | 3 | insufficient_evidence | 1 | 1 | 2 | installation_conditions, static_source | 14.7 |
| npm-playwright | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 12.4 |
| npm-notion | 3 | insufficient_evidence | 0 | 1 | 11 | installation_conditions, static_source | 15.9 |
| npm-context7 | 3 | insufficient_evidence | 0 | 4 | 23 | installation_conditions, static_source | 2.9 |
| npm-mcp-remote | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 16.6 |
| npm-firecrawl | 3 | insufficient_evidence | 0 | 0 | 0 | installation_conditions, static_source | 13.6 |
| npm-tavily | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 2.2 |
| npm-supabase | 3 | insufficient_evidence | 0 | 0 | 2 | installation_conditions, static_source | 15.4 |
| npm-chrome-devtools | 3 | insufficient_evidence | 0 | 1 | 5 | installation_conditions, static_source | 15.1 |
| pypi-fetch | 3 | insufficient_evidence | 1 | 4 | 4 | installation_conditions, static_source | 3.2 |
| pypi-git | 3 | insufficient_evidence | 0 | 2 | 1 | installation_conditions, static_source | 2.8 |
| pypi-time | 3 | insufficient_evidence | 0 | 1 | 0 | installation_conditions, static_source | 2.5 |
| pypi-qdrant | 3 | insufficient_evidence | 0 | 1 | 1 | installation_conditions, static_source | 2.5 |
| pypi-arxiv | 3 | insufficient_evidence | 0 | 0 | 1 | installation_conditions, static_source | 3.5 |
| pypi-markitdown | 3 | insufficient_evidence | 1 | 0 | 1 | installation_conditions, static_source | 2.1 |
| pypi-mcp-proxy | 3 | insufficient_evidence | 0 | 0 | 3 | installation_conditions, static_source | 2.9 |
| oci-fetch | 3 | insufficient_evidence | 1 | 0 | 0 | component_analysis, static_source | 62.1 |
| oci-time | 3 | insufficient_evidence | 0 | 0 | 0 | component_analysis, static_source | 70.4 |
| oci-git | 3 | insufficient_evidence | 0 | 0 | 0 | component_analysis, static_source | 76.2 |
| oci-github | 3 | insufficient_evidence | 0 | 0 | 0 | component_analysis, static_source | 96.9 |
| url-deepwiki | 0 | use_with_conditions | 3 | 0 | 0 | - | 10.2 |
| url-context7 | 0 | review_current | 2 | 0 | 0 | - | 7.1 |
| url-microsoft-learn | 0 | use_with_conditions | 3 | 0 | 0 | - | 9.3 |
| url-huggingface | 0 | use_with_conditions | 3 | 0 | 0 | - | 6.2 |
| url-gitmcp | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.3 |
| url-notion | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.3 |
| url-linear | 3 | insufficient_evidence | 0 | 0 | 0 | initialize, prompts/list, resources/list, resources/templates/list, schema_fields, tools/list | 1.3 |
