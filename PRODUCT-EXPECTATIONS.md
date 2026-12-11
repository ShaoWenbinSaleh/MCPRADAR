# MCPRADAR Product Expectations and Measured Results

As of 2026-12-04, the version under test is 0.3.3. MCPRADAR is the independent, MIT-licensed Python CLI in the AISS Radar family that focuses on MCP security auditing. It is for people who are about to install a package, enable a client configuration or connect to a remote service.

**What works today is first-contact auditing, artifact pinning and evidence location. The capability furthest from the product expectation is automatically producing installation conditions.** In the two independent npm blind tests of 0.3.3, all 11 bare package names could be audited, but only 1 package produced a package-specific startup condition that could be verified back in the code. When a remote URL is enumerated successfully, the report can already say which tools the current identity can see and which fields a call must submit. These two capabilities should be accepted separately. [Independent blind test](evidence/blind-0.3.3/README.md) · [Expanded blind test](evidence/blind-0.3.3-expanded/README.md)

## What decisions a user should be able to make from a report

| What the user has | Product expectation | Where the conclusion holds |
|---|---|---|
| Only an npm package name | On first use, pin the version, verify the downloaded bytes, and locate the startup entry and tools; point out which argument or setting restricts writes, network exposure or credential use, with links to where it is parsed and where it takes effect. | A restriction switch in the package only proves it can be configured that way. Whether the user actually enables it needs deployment evidence. |
| Only an MCP URL | Without source code, negotiate the protocol under the current identity and enumerate tools and inputs, helping the user decide which data may be handed to the service. | Anonymous and signed-in identities are observed separately. Refusals, rate limits and empty lists are recorded separately; server-side data retention and tool side effects need other evidence. |
| Source code, an extension, a native program or a client configuration | From whatever each provides, determine the launch target, the capabilities in code or declarations, and verifiable identity and authorization clues. When several materials can be correlated, trace them to the same artifact. | Source declarations, static capabilities of the release, effective deployment authorization and runtime observation each get their own evidence. Upgrade comparison is a separate use; a first audit needs no previous version. |

The report should keep a coverage state for every check. In this document `partial` means only part of the evidence for that item was obtained; `not_run` means it was not executed; `insufficient_evidence` is a report action. Even when one fact is already enough to require narrowing a directory or postponing installation, other checks may still be partial. [Development plan](AISS-Radar-MCP-MVP-Plan.md)

## Where the six input families A–F stand in real tests

| Family | Real evidence obtained | What it cannot yet approve |
|---|---|---|
| A Source | After a fix, the Redis sample lists 54 production candidates and 2 test declarations. Findings where integration tests start subprocesses are also labeled with the test context. | File and directory names only help classification; production reachability, Redis ACLs and the tools actually exposed online remain unknown. |
| B Packages and images | The Filesystem npm sample pins the tarball and locates the read-only switch, the explicitly allowed directories and the Roots restriction. | This package took part in development. Its success does not represent other npm packages and cannot be extrapolated to real installation conditions for PyPI or OCI. |
| C Desktop extensions | The Code Index MCPB reads 5/5 tools correctly from the manifest, each name mapped to a JSON Pointer, including deleting the index. | A manifest declaration does not prove the tool is callable, nor that it would delete source files. |
| D Native and single-file programs | The Darwin arm64 release of GitHub MCP Server matches the official digest, its code-page integrity verifies, and it is identified as ad hoc signed. | The actual read-only options, token permissions and notarization status still need evidence. |
| E Remote endpoints | Given only the DeepWiki URL, it enumerated 3 anonymous tools; the Q&A tool also requires a free-text question. | It can decide which inputs may leave the machine; backend read-only behavior, retention period and the tool set after sign-in are unknown. |
| F Client configurations | All 14 servers in a real VS Code configuration were recognized. The 3 npm entries using @latest keep the package name, floating tag and unpinned status. | The file is a public configuration template; the actual authorization of all 14 entries is unknown. |

A–F in the table are input forms. stdio, Streamable HTTP and legacy SSE are an independent transport dimension. The real URL blind tests used Streamable HTTP; stdio and behavior observation on Linux and macOS ARM64 have separate VM records for in-house samples. Windows runtime observation was skipped as required. [Original samples for the six families](evidence/real-world/README.md) · [Same samples before and after the fix](evidence/retest-0.3.1/README.md) · [Transport and platform acceptance](ACCEPTANCE.md)

## Blind tests after freezing the rules

In each round the inputs were registered and the wheel frozen before any real sample was run. Packages were given only by name and endpoints only by URL; no historical baseline was provided. No business tool was executed. Failed samples stay in the denominator.

| Version and batch | Bare npm package names | Anonymous URLs |
|---|---|---|
| 0.3.2 round 1 | 0/3 packages produced specific conditions. A human found transport-value restrictions in the original Memory and Context7 packages. These two samples were later used to adjust rules, so their retests count as development regression. | Learn and Context7 both enumerated, but description analysis treated the ordinary words "this" and "Resolve" as target tool names. |
| 0.3.3 first independent batch | 1/3. Postgres detected "at least one startup argument"; mcp-remote missed the condition that allows non-loopback HTTP; the Sentry compressed entry exceeded the budget. | Svelte enumerated 4 tools; Exa returned 403 on anonymous initialization. |
| Same 0.3.3, expanded blind test | 0/8. The SHA-256 and registry SRI of all 8 pinned tarballs were checked independently. A generic review reminder in the Notion report was not counted as a package-level condition. | 2 of 8 different URLs succeeded on the first attempt; Hugging Face hit 429 midway through the first handshake and succeeded on retry, 3/8 in total. The other 5 returned 401 or 403. |

**Combining both 0.3.3 batches**, specific startup conditions were produced for **1/11 packages**; anonymous enumeration succeeded on the first attempt for **3/10 URLs**, or **4/10** counting a retry of the same address. The first measures whether a package produced at least one evidence-backed condition; the second is also affected by each service's access policy. Neither can be used as a security risk-detection rate. The 0.3.3 automated regression had 131 tests, 125 passed and 6 skipped. [Round-1 pre-registration](evidence/blind-0.3.2/protocol.md) · [0.3.3 case-by-case verification](evidence/blind-0.3.3/README.md) · [Expanded blind-test verification](evidence/blind-0.3.3-expanded/README.md)

## How the next delivery is accepted

| Priority gap | Regression requirement on known samples | Acceptance on new samples |
|---|---|---|
| How startup options change authentication and transport | The Notion report locates both the argument parsing and the HTTP authentication middleware; mcp-remote locates the protocol, the host check and the rejection branch. | For packages newly selected after the freeze, verify each condition and where it takes effect. When there is only help text, or a configuration field is not passed into the restriction branch, keep it partial. |
| Required versus optional credentials | Slack locates two required variables and the exit when they are missing; GitHub's optional PAT must not be written as a startup prerequisite. | Record evidence separately for required, optional and undeterminable; never infer a token's actual scope from the variable name. |
| Remote descriptions and tool identity | Hugging Face's "Use this skill" must not produce a tool named "this"; genuinely named cross-tool instructions should point to a listed object. | Keep the protocol responses from the same run and check the raw text, the extracted target and the current identity's list separately; after rate limiting, keep both results of the retry. |

Omissions already exposed should enter the regression set. Packages and URLs that never took part in rule tuning stay listed separately, reporting whether conditions were correct, what was missed despite evidence, and which inputs could never provide valid authorization or runtime evidence. [Notion source location](evidence/blind-0.3.3-expanded/notion/verification.json) · [Slack source location](evidence/blind-0.3.3-expanded/slack/verification.json) · [Hugging Face protocol responses from the same run](evidence/blind-0.3.3-expanded/huggingface-retry/discovery.json)
