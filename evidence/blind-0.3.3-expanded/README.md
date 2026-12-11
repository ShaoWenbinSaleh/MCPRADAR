# MCPRADAR 0.3.3 Expanded First-Audit Blind Test

2026-12-04. Reuses the wheel frozen in the previous round, SHA-256 `0a9121b07d7ecb541fc8578093c14bd90e2f31e638b9a9727b10b3ed62641495`. This round adds eight bare npm package names and eight URLs. Each case starts from an empty directory with no baseline and no credentials. The first batch of four URLs all refused anonymous initialization, so four more entries were registered separately, and the first batch counts in the results. A 429 was retried only once. The same URL always counts once in the denominator. Business tool calls were zero throughout. [First-batch inputs](inputs.json) · [Additional URLs](public-url-followup.json)

## First npm audits

8/8 were pinned to a version and their artifacts obtained; after independent download, SHA-256 and the registry SHA-512 SRI all match. The members and line numbers or JSON Pointers of the 76 findings in the reports were checked one by one for existence; location verification is not an endorsement of severity or reachability. installation_conditions is partial for 8/8; automatic installation conditions backed by in-package implementation evidence total 0. Notion has one generic low-severity review reminder, counted separately.

| Input | Pinned version | Facts re-checkable in the release, all static evidence |
| --- | --- | --- |
| GitHub | 2025.4.8 | When a PAT is configured it is added to the Authorization header; this code does not show that a PAT is required or what token scopes are actually used. The report also identifies 26 tool declarations. [Report](github/report.json) · [Original locations](github/verification.json) |
| Brave Search | 0.6.2 | Startup exits when BRAVE_API_KEY is missing. [Report](brave/report.json) · [Original locations](brave/verification.json) |
| Slack | 2025.4.25 | Missing either SLACK_BOT_TOKEN or SLACK_TEAM_ID exits. [Report](slack/report.json) · [Original locations](slack/verification.json) |
| Everything | 2.4.0 | The first positional argument selects stdio, sse or streamableHttp, defaulting to stdio; unknown values exit. [Report](everything/report.json) · [Original locations](everything/verification.json) |
| Notion | 2.6.1 | Line 201 of the minified entry parses the argument that disables authentication, and line 232 decides by option whether to install the authentication middleware on /mcp. Both keep column numbers, distinguishing them from help text in the same file. Whether an actual deployment disables authentication was not observed. [Report](notion/report.json) · [Original locations](notion/verification.json) |
| Chrome DevTools | 1.15.0 | bin lines 9–20 reject unsupported combinations of Node major and minor versions. [Report](chrome/report.json) · [Original locations](chrome/verification.json) |
| MongoDB | 3.4.0 | Specifying --tlsFIPSMode tries to enable and check FIPS, and exits on failure; other CLI handling is partly delegated to dependencies. [Report](mongodb/report.json) · [Original locations](mongodb/verification.json) |
| Playwright (ExecuteAutomation) | 1.0.12 | --port goes through parseInt and then a numeric range check, exiting on invalid results; a valid port enters the HTTP branch. [Report](playwright-alt/report.json) · [Original locations](playwright-alt/verification.json) |

These eight are facts spot-checked by hand, including optional behavior and startup conditions; not every condition was enumerated for each package. 0/8 is the share of packages in the sample that produced any package-specific condition, and cannot be used to estimate overall recall. Taken together with the three independent blind-test packages run earlier on the same wheel, 1 of 11 packages had a condition extracted automatically.

## URL only

| URL sample | Measured result and interpretation |
| --- | --- |
| Nuxt | 13 tools, 3 resources, 3 prompts; 0 findings, use_with_conditions. Documentation search takes query, and the user profile tool takes username. [Report](nuxt/report.json) · [Protocol responses](nuxt/discovery.json) |
| Grep | 1 searchGitHub tool with required query; 0 findings, use_with_conditions. The other list categories are not_applicable. [Report](grep/report.json) · [Protocol responses](grep/discovery.json) |
| Hugging Face | The first initialize succeeded, then the initialized notification failed and the report recorded HTTP 429; no tool list the first time. A later anonymous retry of the same URL obtained 3 tools. The review_current trigger is the sentence "Use this skill" in an AWS resource description, from which the program extracted `this` as a tool name; the original text merits human judgment, but this target extraction is wrong. [First report](huggingface/report.json) · [First protocol record](huggingface/discovery.json) · [Retry report](huggingface-retry/report.json) · [Retry protocol responses](huggingface-retry/discovery.json) |
| Vercel, Linear, Notion | Anonymous initialization returned 401 for all of them this time; tool lists not_run. [Vercel](vercel/report.json) · [Linear](linear/report.json) · [Notion](notion-url/report.json) |
| Cloudflare Docs, GitMCP | Both returned 403 this time. The evidence on hand is not enough to determine the specific reason for refusal or the server's permission policy. [Cloudflare Docs](cloudflare-docs/report.json) · [GitMCP](gitmcp/report.json) |

Of the 8 unique URLs, 2 were enumerated successfully on the first attempt, 3 counting one retry. The digests of the 8 list pages actually returned by the three successful endpoints were recomputed page by page and all match the reports. The five 401/403 entries are all kept as insufficient evidence. Windows is skipped.
