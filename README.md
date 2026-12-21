# MCPRADAR — MCP Security Auditor

[![Release](https://img.shields.io/github/v/release/ShaoWenbinSaleh/MCPRADAR?include_prereleases)](https://github.com/ShaoWenbinSaleh/MCPRADAR/releases) [![Tests](https://github.com/ShaoWenbinSaleh/MCPRADAR/actions/workflows/test.yml/badge.svg)](https://github.com/ShaoWenbinSaleh/MCPRADAR/actions/workflows/test.yml) [![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)

**MCPRADAR** is an open-source Model Context Protocol (MCP) security auditing CLI. Inspect MCP servers, npm and PyPI packages, Docker/OCI images, source code and AI client configurations before installation or connection. Identify exposed tools, credential requirements, startup restrictions and permission changes with traceable evidence.

Designed for developers, security researchers and platform teams auditing MCP supply-chain risk and server configurations.

## Quick start

Requires Python 3.12+ ([latest release](https://github.com/ShaoWenbinSaleh/MCPRADAR/releases)).

```sh
git clone https://github.com/ShaoWenbinSaleh/MCPRADAR.git
cd MCPRADAR
python -m pip install '.[grammars,native]'
mcp-radar doctor
```

Run an audit directly, without creating a workspace:

```sh
# Audit an npm MCP server
mcp-radar audit @modelcontextprotocol/server-filesystem

# Audit a PyPI package
mcp-radar audit --kind pypi mcp-server-fetch

# Enumerate a remote MCP endpoint
mcp-radar audit https://mcp.deepwiki.com/mcp

# Audit an AI client configuration
mcp-radar audit --kind config --client cursor --config-scope project ./mcp.json

# Export an offline HTML security report
mcp-radar audit @modelcontextprotocol/server-filesystem --format html -o report.html
```

Static inspection requires macOS `sandbox-exec`, Linux `bubblewrap`, or an offline Docker inspector. See the [installation and isolation guide](docs/USAGE.md#installation-and-self-check).

## Security audit capabilities

| Audit target | Evidence |
|---|---|
| npm, PyPI, Git and source directories | Version pinning, package integrity, tool declarations, startup conditions and credential requirements |
| Docker and OCI images | Platform-specific digests, layer history and entrypoints |
| MCPB, DXT, VSIX, ASAR extensions | Manifest permissions, declarations and component digests |
| ELF, Mach-O, PE and packaged binaries | Binary metadata, imports, signature checks and capability indicators |
| Remote MCP servers | Streamable HTTP and legacy SSE, paginated tool/resource/prompt enumeration, schema and description analysis |
| AI client configuration | Redacted launch settings, unpinned dependencies, mounts and signed authorization receipts |

Additional workflows include cross-version comparison, human review, OAuth-authorized enumeration and controlled observation in disposable Linux or macOS VMs. Reports support text, JSON and offline HTML.

## Evidence and safety

MCPRADAR verifies artifact digests and records source locations or JSON Pointers alongside findings. Static audits never execute install scripts or target code. Remote enumeration uses protocol handshakes and list requests without invoking business tools. Authorized runtime observation requires a digest-bound grant and a separate disposable VM runner.

Coverage is explicit (`complete`, `partial`, `failed`, `not_run`, `not_applicable`). Static indicators do not establish exploitability, effective token scope or remote server behavior. Incomplete evidence is reported as such.

For CI, use `--fail-on review` to require human review of qualifying findings. The default exit policy flags incomplete required coverage. See [exit codes](docs/USAGE.md#decision-fields-and-exit-codes).

## Release and validation

Current release: **0.3.7b1** (public beta). The source and installed-wheel suites each passed 252 tests, with five dedicated-VM tests pending a fresh run. The 21 pinned PyPI credential samples and 14 distribution budget cases passed. Independent detection accuracy, recall and production pilot targets remain under evaluation.

## Documentation

- [CLI usage and workflows](docs/USAGE.md) — installation, all input kinds, reports, comparisons, OAuth and CI
- [Linux VM runner](RUNNER.md) and [macOS VM runner](docs/MACOS_RUNNER.md) — isolated runtime observation
- [Acceptance and evidence](ACCEPTANCE.md) — engineering validation and limitations
- [Benchmarks](benchmarks/corpus.json) — reproducible public MCP corpus
- [Technical design](AISS-Radar-MCP-MVP-Plan.md) — architecture and evaluation criteria

## License

MCPRADAR is released under the [MIT License](LICENSE). The bundled Unicode confusables table retains its own license.
