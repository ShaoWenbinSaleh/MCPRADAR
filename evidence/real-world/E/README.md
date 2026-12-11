# E · First URL Connection Audit of DeepWiki

At 2026-12-04 05:49 UTC, the only input given to MCPRADAR 0.3.0 was DeepWiki's official public MCP URL. The release wheel's console entry was run from a temporary directory with `mcp-radar audit https://mcp.deepwiki.com/mcp`. None of the six requests carried Authorization. The report is `first_seen`, `baseline: null`, exit code 0. This entry serves public repositories. [Official connection guide](https://docs.devin.ai/work-with-devin/deepwiki-mcp)

**Connection decision**: teams that need to query public repositories and allow repository names and question text to be submitted to DeepWiki have grounds to approve this anonymous entry. If a team requires prior verification of server-side data retention, actual access permissions or the tool set after sign-in, this evidence can only support "pending review". The CLI's overall action and the actions of all three tools are `use_with_conditions`; the report itself only said "limited to this protocol surface and identity", and the specific data conditions above come from human review. [Original first-audit report](report.json) · [Protocol record from the same run](discovery.json)

## Findings and raw evidence

The report's `findings` is empty. The number of business tool calls actually sent to the server during enumeration is 0. Below is an item-by-item check of the report's six `complete` checks and the tool inputs. All pointers are relative to the root of the protocol record file from the same run.

| Report check | Raw evidence | What the person connecting can conclude |
| --- | --- | --- |
| initialize | `/requests/0/result/serverInfo` is DeepWiki 4.0.2 and `/requests/0/result/protocolVersion` is 2025-11-25; the same response declares support for tools, resources and prompts | At this time this anonymous client completed Streamable HTTP negotiation. The version is self-reported by the service. |
| tools/list | `/requests/2/result/tools` has length 3 and the response has no nextCursor | All three tools can be located in the anonymous list; they can be filtered by name when connecting. |
| resources/list | `/requests/3/result/resources` is `[]`, HTTP 200 | This identity received an empty resource list at this time. |
| resources/templates/list | `/requests/4/result/resourceTemplates` is `[]`, HTTP 200 | No resource templates were published this time. |
| prompts/list | `/requests/5/result/prompts` is `[]`, HTTP 200 | No protocol-level prompt objects were published this time. |
| schema_fields | `/requests/2/result/tools/{0,1,2}/inputSchema` are all objects, each with `additionalProperties: false`. The required fields are checked one by one in the table below | Shows the input types the protocol will hand to the remote service. Whether the backend enforces the same validation is still unknown. |

| Tool | Original location in the tool list | Verified declarations and conditions |
| --- | --- | --- |
| ask_wiki_question | `/requests/2/result/tools/0/inputSchema` | `required` contains `repoName` and `question`; the former accepts one repository or an array of strings, the latter is free text. When deciding whether to enable it, include question content in the data allowed to be submitted. The description says at most 10 repositories, but the array schema has no `maxItems`, so the actual limit is unknown. |
| read_wiki_contents | `/requests/2/result/tools/1/inputSchema` | `repoName` is the only declared property and a required string. The tool description says it reads repository documentation. |
| read_wiki_structure | `/requests/2/result/tools/2/inputSchema` | The only declared property and required field is again `repoName`. The tool description says it gets the list of documentation topics. |

All three original tool objects omit `annotations`. The `read_` names and descriptions support a judgment about intended use but cannot confirm that the implementation is read-only. The initialization instructions at `/requests/0/result/instructions` also contain 21 lines introducing tools explicitly marked as private mode. The anonymous list gives only the 3 tools in the table; if the identity changes in future, fetch the list again under the new identity. Zero rule hits only show that the current rules raised no alert on these declarations. Evidence for server-side execution, data destinations, retention periods and granted permissions is still missing. [Protocol record from the same run](discovery.json)

## Verification method

The same run was recorded outside the release wheel's original console entry. When the network client opened a response, the observer recorded only the HTTP verb, method name, sequence number, whether an identity header was present, the status code and the content type, and copied the public JSON-RPC `result` after the original response validator returned. The endpoint received 6 POSTs in total: `notifications/initialized` returned 202, and the other five returned 200 with `text/event-stream`. This is Streamable HTTP's response encoding. The record omits raw HTTP header values, transport framing and the empty notification response body. [Protocol record from the same run](discovery.json)

The SHA-256 of the four pages was recomputed independently with the Python standard library using sorted keys, compact separators and the default ASCII encoding, matching the report's `details.pages` one by one; all three raw tool declarations match their `declarationDigest`. After sorting each schema's `required` in this case, the three `comparisonDigest` values and six field digests also match one by one. The URL identifies the service entry; the immutable artifact of the current backend deployment remains unknown. [Original first-audit report](report.json) · [Protocol record from the same run](discovery.json)
