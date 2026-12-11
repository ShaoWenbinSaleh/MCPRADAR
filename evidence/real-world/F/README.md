# F · First Review of Playwright MCP in a VS Code Configuration

**Defer the installation decision until the version is pinned.** Line 70 of the real project configuration gives Playwright the argument `@playwright/mcp@latest`. The released CLI recognizes that this entry starts through `npx` over `stdio`, but outputs no package name, floating tag or source candidate. The report alone cannot determine which package or version will be installed. A reviewer can recover the package name from the original configuration, choose a specific version and then audit the npm artifact. The configuration location also cannot prove that the client actually started it, or which browser identity it can use. [Upstream lines 67–73](https://github.com/microsoft/skills/blob/47eb3888eb42aef074fcb617931bf6e5934e45d9/.vscode/mcp.json#L67-L73) · [Original CLI report](report.json)

In a new directory, the release wheel 0.3.0 ran `mcp-radar audit --kind config .vscode/mcp.json`, specifying only the report output path in addition, with exit code 0. The input is the complete public template at microsoft/skills commit `47eb3888eb42aef074fcb617931bf6e5934e45d9`, keeping its location and file name in the repository. The original file's SHA-256 is `99ac547cb697e67d104d17375642f7a8f73cd34f2444d27eada8196d68cda926` and its Git blob is `bd54b06f83bebe4f1aa9b0f06ed7670c3bec4b71`. The `source.sha256` in the report is the digest of the redacted projection, and an independent recomputation matches. [Upstream file at the pinned version](https://github.com/microsoft/skills/blob/47eb3888eb42aef074fcb617931bf6e5934e45d9/.vscode/mcp.json) · [Item-by-item verification record](checked-entries.json)

## Original text and projection of the 14 servers

The report recognizes the configuration as VS Code, with `configScope` `unknown`. All 14 servers in the original text correspond one-to-one to the projection by name: 9 local commands and 5 URLs. The original pointer is `/servers/<name>`, and the report column gives the index into the `/details/servers` array. `http` for URL entries describes the configuration form; this static audit did not negotiate any transport. [All original text and report pointers](checked-entries.json)

| Original server name and lines | Report index | Verification result |
| --- | --- | --- |
| ESLint, 29–33 | 0 | The original is `npx eslint --mcp`; the projection keeps the launcher and the npm name `eslint`, with an empty version, and does not keep the mode argument. |
| aspire, 3–10 | 1 | The original is `aspire mcp start`; the projection gives only an `other` launcher. The specific command and program version must be checked against the original and the local installation record. |
| chrome-devtools, 11–16 | 2 | The original is `chrome-devtools-mcp@latest`; the projection keeps `npx` with no package name or tag. |
| context7, 17–24 | 3 | The original is `npx -y @upstash/context7-mcp@latest`; the projection keeps `npx` with no package name or tag. |
| deepwiki, 25–28 | 4 | Host `mcp.deepwiki.com` and route `/sse` match the original. The address tested in sample E is `/mcp` on this host, so the two records correspond to different paths. |
| github, 34–37 | 5 | Host `api.githubcopilot.com` matches; the original path `/mcp/` is not projected. The full endpoint cannot be recovered from the host alone. |
| huggingface, 38–44 | 6 | Host and `/mcp` match; the original declares Authorization and references an interactive input placeholder. The projection keeps only `credentialHeaderDeclared: true`, which can be used to require a review of token permissions before connecting. The specific token, its scopes and whether it is sent are unknown. |
| markitdown, 45–51 | 7 | `uvx` and the PyPI name `markitdown-mcp` both correspond; the original has no version. |
| memory, 52–62 | 8 | The npm name `@modelcontextprotocol/server-memory` and the environment variable name `MEMORY_FILE_PATH` both correspond; the path input placeholder in the configuration did not enter the report. The actual path and read/write permissions are unknown. |
| microsoft-docs, 63–66 | 9 | Host `learn.microsoft.com` matches; the original path `/api/mcp` is not projected. |
| playwright, 67–73 | 10 | The original package argument is `@playwright/mcp@latest`; the projection keeps the server alias, `npx` and `stdio`, with no `sourceHint`. The npm artifact cannot be associated from the report alone. |
| sequentialthinking, 74–81 | 11 | The npm name `@modelcontextprotocol/server-sequential-thinking` corresponds; the original does not pin a version. |
| svelte, 82–84 | 12 | The original has only a URL; the projection extracts `https`, `mcp.svelte.dev` and `/mcp` and classifies it as HTTP. |
| terraform, 85–94 | 13 | The Docker image name `hashicorp/terraform-mcp-server` corresponds; the original has no digest, and the projection explicitly gives `fixed: false`. Installation approval still needs a chosen image digest. |

## What the report action can support

`findings: []`, and the report action is `no_issue_found`. The only required check here is `config_projection`, which is `complete`; all 14 `effectiveAuthorization` values are `unknown`, and `effective_authorization` is `not_run`. The configuration template provides no trusted client effectiveness receipt. All three npm entries with `@latest` are missing their package names, and the CLI raised no alert for this gap. Hugging Face's credential header flag and Terraform's `fixed: false` can both serve as approval inputs, but they too appear only in the details. Based on this real sample, family F can already provide a configuration inventory and limited approval clues, while installation judgments about specific artifact identity, execution and authorization remain partial. [Original CLI report](report.json) · [Item-by-item verification record](checked-entries.json)
