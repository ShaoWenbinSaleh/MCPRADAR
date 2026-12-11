# Third-batch PyPI Credential Classification Blind Test

5 real release packages. The initial run was pinned to the second round's fixed build, and each sample was registered before reading source. The last two packages are targeted extra samples. Both rounds only statically audited the releases, used the same bytes and completed wheel RECORD verification. Independence is based on the rules, tests and historical samples searchable in the repository. Source annotation and fixes were done by the same auditor. [Registration order](protocol.md) · [Release versions and SHA-256](samples.json) · [Frozen and fixed builds](scanner/) · [Initial](baseline/) · [Same-sample retest](retest/)

| Release and field | Source in the wheel and behavior | Initial → retest |
|---|---|---|
| todoist-mcp 0.4.0 · TODOIST_API_TOKEN | todoist_mcp/__init__.py:38 starts with no arguments, and server.py:12–22 creates a default AuthManager. In auth.py:11–36 the default runtime token and configuration path are both empty, and it raises when the environment variable is also empty. api_v1.py:16 builds the Bearer header. Programmatic callers can pass a token; constructing AuthManager directly can also specify a configuration file. | unconfirmed → required, with the credential resolution method and the condition that its fallback sources are all empty |
| arxiv-mcp-server 0.8.2 · SEMANTIC_SCHOLAR_API_KEY | arxiv_mcp_server/config.py:133 is an empty string, and tools/citation_graph.py:120–130 writes x-api-key only when it is non-empty after stripping. The request can still be built when it is absent. | Missed → optional |
| mcp-nixos 3.1.1 · MCP_NIXOS_TRANSPORT | mcp_nixos/server.py:590–594, 619–621 select stdio or HTTP | unconfirmed credential → transport configuration |
| Same package · MCP_NIXOS_HOST | server.py:595, 619 HTTP listening address | unconfirmed credential → host configuration |
| Same package · MCP_NIXOS_PORT | server.py:596–603, 619 converted to an integer and the port range validated | unconfirmed credential → port configuration |
| Same package · MCP_NIXOS_PATH | server.py:605–619 defaults to /mcp and checks for an absolute path | unconfirmed credential → path configuration |
| mcp-server-calculator 0.2.1 | mcp_server_calculator/__init__.py enters local arithmetic evaluation and the server entry at calculator.py:6, 55, 59; no authentication environment reads in the package | empty → empty |
| mcp-server-reddit 0.2.1 | mcp_server_reddit/__init__.py:13–14 starts the server, and RedditServer in server.py creates redditwarp.SYNC.Client() with no arguments. Only explicit inputs in the release were verified; dependency internals are unknown. | empty → empty |

## Coverage of ordinary configuration

Todoist's --project-path, --host, --port and --transport are all ordinary CLI arguments (__init__.py:13–43); project-path is parsed but not passed to the constructor. In arXiv config.py:116–132, the application name, version, counts, timeouts, retries, backoff, listening and CORS fields are all ordinary configuration. tools/download.py:1286–1409 also reads four test switches. None of these were mixed into the credential list, but the scanner did not list all of them in environmentSettings. NixOS's STATELESS_HTTP is passed to run through env_bool (server.py:194–203, 618–619) and is likewise not listed separately; FASTMCP_ENV_FILE at __init__.py:21 is an environment write. The two empty credential lists only cover the source visible in the wheels.

The six confirmed classification errors in the initial run were corrected in the pinned-byte retest. This sample has one positive example of each credential type, which is not enough to estimate overall accuracy for external packages. Both the initial run and the retest return 3; coverage is in each package's report.

## Boolean configuration follow-up retest

The same five wheels passed RECORD verification again. mcp-nixos/server.py:195 reads the environment through a parameter, line 618 passes MCP_NIXOS_STATELESS_HTTP, and line 619 passes the result to the stateless_http parameter of FastMCP.run. The new rule follows these three source locations to identify a fifth ordinary setting. Comparing the credential records and configuration sets package by package before and after, the only new item is this switch. [Five-package retest output](boolean-retest/) · [Scanner used](scanner/boolean-retest/)

## FastMCP same-name binding regression

The old rule treated run(host=...) on an ordinary object as FastMCP configuration evidence in all four constructed counterexamples. The counterexamples cover a same-named function parameter, module reassignment, nested functions and local reassignment. After the fix, all four withdraw the unsupported classification. A retest on the same five releases, comparing every entry of credentialRequirements and environmentSettings (including evidence locations) package by package, matches the previous round exactly. [Real-package retest](binding-retest/) · [Scanner](scanner/binding-retest/)
