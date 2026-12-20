# MCPRADAR

MCPRADAR is an independent, MIT-licensed Python CLI for developers and security reviewers who are about to install an MCP package, enable a client configuration or connect to a remote MCP service. Without a prior baseline and without executing the audited artifact, it pins the exact version on first contact, verifies integrity, extracts startup restrictions and credential requirements, and enumerates a remote server's protocol surface. In a private workspace it can also track changes across versions, verify deployment authorization receipts and record observations from disposable VMs.

- **Current release**: `0.3.7b1` (public beta, Python `>=3.12`; the core has no third-party runtime dependencies)
- **Core principles**: never runs install scripts, never calls a remote server's business tools, keeps per-check coverage evidence (`complete` / `partial` / `not_run` / `not_applicable`), and never infers token scopes from variable names.

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/) [![Tests](https://github.com/ShaoWenbinSaleh/MCPRADAR/actions/workflows/test.yml/badge.svg)](https://github.com/ShaoWenbinSaleh/MCPRADAR/actions/workflows/test.yml)

## Release status

This beta is intended for developers and security researchers to evaluate MCP audits and evidence workflows. The current regression suite exercises source and installed-wheel behavior, including 21 pinned PyPI credential samples and 14 distribution budget cases. Five opt-in integration tests require provisioned Linux and macOS disposable VM runners and are pending a rerun against this release. Historical VM acceptance evidence is available in [ACCEPTANCE.md](ACCEPTANCE.md). Independent detection accuracy, recall and production pilot targets remain under evaluation.

---

## Why MCPRADAR

MCP (Model Context Protocol) servers let AI clients read and write files, call external APIs and run commands. Installing an MCP package, adding an entry to a client configuration or connecting to a remote MCP URL means handing local files, credentials and conversation data to third-party code. Yet *before installing*, a user usually has only **a package name, an image reference, a URL or a configuration snippet**, and cannot easily answer these questions:

| The user's question | The evidence MCPRADAR provides |
|---|---|
| Which exact bytes am I installing? Do they match the registry's declaration and the publisher's provenance? | Pinned version and SHA-256, checked against npm SRI / wheel `RECORD` / OCI manifest digests and SLSA provenance |
| Which tools does it register? Which ones write files, make network requests or start processes? | Tool declarations plus read/write/network/process signals, each linked to a source file line and column |
| Which credentials does it need at startup, and what happens if they are missing? | Environment variables classified as `required` / `optional` / `unconfirmed`, with the code location that fails when one is missing |
| Which flags restrict it to read-only, specific directories or loopback-only? Which switches relax its defaults? | Startup conditions parsed from `argparse` / `click` / `commander` / `yargs` and others, with the location where each takes effect |
| Which tools does a remote service expose to my current identity, and which fields must I submit? Do the descriptions hide instructions that steer the model toward other tools? | Read-only `initialize` and fully paginated `*/list` enumeration, input-schema field fingerprints, cross-tool instruction and invisible-character detection |
| Does my client configuration contain unpinned `@latest` entries, plaintext secrets or over-broad mounts? | A redacted allowlist projection, launcher recognition and signed policy-receipt verification |
| What changed in tools, permissions and startup conditions in the new version? | Cross-version `compare` and recorded human `review` decisions |

MCPRADAR answers these questions **without executing the audited code**, links every conclusion to concrete evidence (source line and column, JSON Pointer, raw protocol response, content digest), and states plainly which checks were not completed, instead of producing a blanket "safe / unsafe" score.

### Who it is for

- **Developers**: before adding an MCP server to Claude Desktop, Cursor, VS Code or another client, run one `mcp-radar audit` command to see what it needs, what it can do and how to restrict it.
- **Security and platform teams**: run admission audits for the MCP servers an organization allows, compare new releases and keep a traceable record of review decisions.
- **Administrators and compliance auditors**: verify that deployed client configurations match independently signed policy receipts, and observe real runtime behavior under control in disposable VMs.

### Design principles

1. **Audit on first contact**: no historical baseline, source repository or pre-built workspace is needed.
2. **Never execute the audited code**: no install or build scripts run and no remote business tools are called (only the protocol handshake and list enumeration). Static parsing runs inside `sandbox-exec`, `bubblewrap` or an offline container. Real execution happens only inside a disposable VM under an explicit grant bound to the artifact digest and an expiry time.
3. **Evidence first, honest coverage**: every check has an explicit coverage state. When evidence is insufficient the report says `insufficient_evidence` rather than defaulting to "no problem".
4. **No guessing about permissions**: token scopes are never inferred from variable names. A restriction flag in a package only shows that it *can* be configured that way, not that the deployment enables it.
5. **Reproducible and traceable**: reports record the scanner's own build fingerprint (`scannerDigest`), and the workspace keeps immutable revisions in content-addressed storage for later review and comparison.

### What it does not do

- **It is not a vulnerability scanner or malware classifier**: the `action` field says what needs reviewing next; it is not a risk score, and yield figures are not risk-detection rates.
- **It does not verify server-side behavior**: data retention, effective backend permissions and tool side effects of a remote service need other evidence.
- **It does not replace runtime protection**: behavior beyond the static conclusions can only be confirmed through controlled VM observation or deployment-side controls.

### Workflow overview

```text
  Input                Pin and verify                Analyze (never executes the target)       Output
┌───────────────┐   ┌────────────────────────┐   ┌──────────────────────────────────────┐   ┌───────────────────────┐
│ npm / PyPI    │   │ Download, pin version  │   │ Offline sandboxed static parsing:     │   │ Text summary          │
│ OCI image     │──▶│ and SHA-256; check SRI,│──▶│ manifests, entrypoints, tools,        │──▶│ JSON / offline HTML   │
│ Git / source  │   │ RECORD, manifest, SLSA │   │ startup conditions, credentials,      │   │ coverage + findings   │
│ Extension     │   │ provenance             │   │ native binary capabilities            │   │ conditions + action   │
│ Binary        │   └────────────────────────┘   ├──────────────────────────────────────┤   │ exit code per         │
│ URL / config  │                                │ Remote read-only enumeration:         │   │ --fail-on policy      │
└───────────────┘                                │ initialize + */list                   │   └──────────┬────────────┘
                                                 │ Config redaction + receipt checks     │              │
                                                 └──────────────────────────────────────┘              ▼
                                Optional private workspace: ingest → inspect → compare → review → assess
                                            OAuth-authorized observation · disposable VM observation
```

---

## Capabilities

- **Six input families (A–F) and three transports**: Git repositories and source directories (A); npm, PyPI and OCI releases and images (B); MCPB, DXT, VSIX and ASAR desktop extensions (C); ELF, Mach-O, Universal and PE binaries plus common single-file packers (D); Streamable HTTP and legacy HTTP+SSE remote endpoints (E); and Claude Desktop, Cursor, Windsurf, VS Code, Claude Code and generic client configurations (F).
- **Startup conditions and credential status**: for npm (JS/ESM/CJS, including `commander`, `yargs`, `node:util` `parseArgs`, `process.argv` and cross-file argument forwarding) and Python (`argparse`, `click.option`, cross-module constants and `os.environ` reads in wheels, sdists and source), it extracts CLI argument constraints, file-existence exit conditions, safety override switches (such as `ALLOW_DANGEROUS=true`) and `required` / `optional` / `unconfirmed` environment variables, each linked to a source line and column.
- **Side-effect-free remote probing**: with an anonymous or OAuth identity it runs `initialize` and paginated enumeration (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`), detects cross-tool instructions in descriptions (filtering generic words and keeping the raw protocol text and JSON Pointer), keeps both the rate-limited and the retried attempt when it meets HTTP `429`, and distinguishes `401`, `403` and empty lists.
- **Offline sandboxed parsing with budgets**: static package parsing runs under macOS `sandbox-exec`, Linux `bubblewrap` or an offline local Docker container, with strict memory, expansion-size and `180`-second wall-clock budgets.
- **Persistent workspace and policy receipts**: SQLite WAL and content-addressed storage keep immutable revisions, supporting version `compare`, cross-channel `assess`, OpenSSL detached-signature v2/v1 deployment authorization receipts, and `stdio` / `runtime` behavior observation in dedicated disposable QEMU or Tart VMs.

---

## Installation and self-check

Requires Python `3.12+`:

```sh
git clone https://github.com/ShaoWenbinSaleh/MCPRADAR.git
cd MCPRADAR
git checkout v0.3.7b1
uv tool install '.[grammars,native]'
mcp-radar --version
mcp-radar doctor
```

Or install into a virtual environment:

```sh
python -m pip install '.[grammars,native]'
```

Optional components and isolation requirements:

- **Persistent OAuth token storage**: install the `auth` extra (system keychain): `python -m pip install '.[auth]'`.
- **Offline static sandbox**: requires macOS `sandbox-exec`, Linux `bubblewrap` (`bwrap`), or a local offline container image built for the current CLI version (no network, read-only root file system):
  ```sh
  docker build -f Dockerfile.inspector -t mcp-radar-inspector:0.3.7b1 .
  ```
- **Dynamic runtime observation (optional)**: an external QEMU or Tart disposable-VM runner is needed only when `grant` / `observe --transport stdio|runtime` executes a real package (see [RUNNER.md](RUNNER.md) and [docs/MACOS_RUNNER.md](docs/MACOS_RUNNER.md)). Reviewing code, package structure, client configurations and remote protocol declarations needs no VM.

---

## Quick start: a first audit of one input

The `audit` subcommand runs a standalone audit without initializing a workspace; local static audits create and remove a temporary private workspace automatically. Inputs starting with `http://` or `https://` are treated as `endpoint`, other bare inputs as `npm`, and anything else is selected with `--kind`. `-o` writes atomically and creates missing parent directories.

```sh
# 1. Audit a remote MCP endpoint (negotiates Streamable HTTP; falls back to legacy SSE on 400/404/405)
mcp-radar audit https://mcp.deepwiki.com/mcp

# 2. Audit an npm package and write an offline HTML report with a strict CSP
mcp-radar audit @modelcontextprotocol/server-filesystem --format html -o reports/npm.html

# 3. Audit a local npm tarball, a PyPI package or an extension archive
mcp-radar audit ./package.tgz
mcp-radar audit --kind pypi mcp-server-fetch
mcp-radar audit --kind extension ./server.mcpb

# 4. Audit a Git repository or local directory, an OCI image or a native binary
mcp-radar audit --kind git ./my-mcp-server
mcp-radar audit --kind oci 'ghcr.io/example/mcp-server:1.0.0#platform=linux/amd64'
mcp-radar audit --kind oci 'mcp/fetch:latest#platform=linux/amd64'   # Docker Hub short names expand as in docker
mcp-radar audit --kind binary ./server-bin

# 5. Audit a local client configuration (sensitive fields are redacted; launch commands and mounts are projected)
mcp-radar audit --kind config --client cursor --config-scope project ./mcp.json
```

### Reading the result

On a terminal, `audit` and `report` print a plain-language summary. When the output is redirected or piped, or when `-o` is given, they write the full JSON report instead. Choose explicitly with `--format text|json|html`. For example:

```text
$ mcp-radar audit --kind pypi mcp-server-fetch      # output abridged
MCPRADAR  pypi: mcp-server-fetch@2026.12.11
Pinned:   sha256:80d2a7bfc850
Verdict:  INCOMPLETE - Some required checks could not be completed; nothing below is a clean bill of health.
Tools:    1 found: fetch

How to run it safely (conditions):
  - Passing --ignore-robots-txt relaxes default restrictions; omit it unless explicitly needed.
  - Passing --allow-private-ips relaxes default restrictions; omit it unless explicitly needed.
  - Pass --allowed-hosts when starting this CLI to restrict scope.

Environment variables / credentials:
  - unconfirmed: FETCH_MAX_CONCURRENT_EXTRACTIONS, SystemRoot, PATHEXT, FETCH_TIMEOUT_MS

Capability signals in the code (informational):
  - os.environ.get (x6)
  - subprocess.Popen

Not fully checked:
  - installation_conditions: partial - expected: static analysis does not prove reachability
  - static_source: partial - expected: static analysis does not prove reachability
```

The summary only restates fields of the JSON report; file, line and JSON Pointer evidence for every item is in the JSON (`--format json`). Static source analysis is lexical by design, so `static_source` and `installation_conditions` are normally `partial` for packages. That is why package audits usually end in `INCOMPLETE` even when nothing needs review. Use `--fail-on review` (below) when you want a pass/fail decision.

### Input kinds and coverage

| `--kind` | Accepted input | Main checks and evidence |
|---|---|---|
| `git` | Local directory, source tarball, local Git repository, HTTPS URL (with optional `#ref`) | Pins the commit or a content digest; detects `package.json` / `pyproject.toml` / lockfiles, Python/JS/TS/Go/Rust/Swift tool registrations, read/write signals, and Python/JS startup conditions and credential needs (test paths listed separately from production candidates) |
| `npm` | Registry package name, `@scope/name@version`, local `.tgz` | Downloads and verifies tarball bytes against registry SRI and SLSA v1 provenance; locates the manifest, `bin` entries, lifecycle scripts, startup argument restrictions, credential branches and constant flows |
| `pypi` | PyPI package name (optionally with a version), local `.whl` / sdist `.tar.gz` | Pins the distribution format and SHA-256, verifies wheel `RECORD` integrity, checks sdist `pyproject.toml` / `setup.py` build hooks; extracts Python CLI startup arguments, cross-module constants and environment credential classes |
| `oci` | Registry reference (including Docker Hub short names such as `mcp/fetch` or `node:20`, optional `#platform=...`), OCI layout or tarball | Pins the manifest per platform, parses up to 64 layers, rebuilds whiteouts while keeping layer history digests and the final entrypoint; file bodies from OS and language-runtime paths are hashed but not retained, so the analysis budget goes to the application layers |
| `extension` | `.mcpb`, `.dxt`, `.vsix`, `.asar` (with a sibling `.unpacked` directory) | Exact mapping of manifest and `tools` declarations (with JSON Pointers), entrypoint and platform-compatibility fields, nested components up to four levels and member digests |
| `binary` | ELF, Mach-O, Universal, PE, and PyInstaller / Nuitka / Bun / pkg / nexe | Per-architecture headers, sections and imports (optional `lief` and `capstone`); PE signatures and x64 IAT call sites, Mach-O code-page digests; Apple notarization and Windows revocation are explicitly recorded as unverified |
| `endpoint` | Authorized HTTPS or loopback HTTP MCP URL | Side-effect-free handshake and fully paginated enumeration; records schema field fingerprints, cross-tool description instructions and 401/403/429 response evidence |
| `config` | Claude Desktop / Cursor / Windsurf / VS Code / Claude Code / generic JSON | Allowlist projection; extracts `npx` / `uvx` / `pipx` / `docker` / `node` / `python` launchers, warns about unpinned `@latest`, and verifies v2/v1 administrator-signed receipts |

In Python reports, `required` in `details.credentialRequirements` means that a missing variable makes the located code path fail. For example, when Click's `--token` can also take its value from `APP_TOKEN`, the report lists both input methods in the same condition and marks `APP_TOKEN` as `optional`. When a variable is read only inside a conditional branch and the consequence of its absence cannot be confirmed, the report keeps the source location and marks it `unconfirmed`.

> **Resource budgets**: ordinary source and distribution packages may expand to `128 MiB` (source tree search up to `512 MiB`); OCI input `2 GiB`, decompressed `4 GiB`, at most `64` layers and at most `100,000` files per layer and per effective image (enough for common Python and Node base images); extensions `256 MiB` raw and expanded; native binaries `512 MiB`. One remote endpoint observation indexes at most `384` fields per tool and `8,192` schema fields in total (see [evidence/format-budgets.json](evidence/format-budgets.json)).

---

## Persistent workspace and advanced workflows

To compare versions over time, correlate artifacts from several channels, manage OAuth authorization or verify deployment policy, use the workspace commands (default directory `.mcp-radar`; override with `-w DIR` or the `MCP_RADAR_WORKSPACE` environment variable).

### 1. Cross-version ingestion, comparison and human review

The same version number may correspond to different workspace builds. Each first report records `scannerDigest`, a SHA-256 fingerprint of the scanner's Python source and bundled data; artifacts parsed by the offline inspector also record `inspectorDigest`. Comparisons check these fingerprints. When an older report lacks build evidence or the fingerprints differ, re-inspect both pinned releases with the same build before comparing. The fingerprints cover the project's own files; third-party dependencies and the host environment are verified separately.

```sh
mcp-radar init .mcp-radar
mcp-radar ingest npm ./notes-1.0.0.tgz --subject notes
mcp-radar ingest npm ./notes-1.1.0.tgz --subject notes
mcp-radar inspect SOURCE_1
mcp-radar inspect SOURCE_2
mcp-radar compare REPORT_1 REPORT_2
mcp-radar review COMPARISON_ID --expected-revision 1 --decision defer --reason 'Check the new write permission'
mcp-radar report COMPARISON_ID --revision 2 --format html -o reports/comparison.html
mcp-radar list
mcp-radar backup ./radar-backup
mcp-radar restore ./radar-backup ./restored-workspace
```

### 2. Client configuration correlation and signed policy receipts (v2)

```sh
# Correlate a configuration with the release reports for the same service
mcp-radar ingest config ./client.json --client cursor --client-version 1.2.3 --config-scope project
mcp-radar inspect CONFIG_SOURCE_ID
mcp-radar assess CONFIG_REPORT_ID NPM_REPORT_ID ENDPOINT_REPORT_ID
```

For deployments that need controlled authorization evidence, an independent administrator can create an OpenSSL SHA-256 detached signature over the complete original configuration and the policy receipt, which auditors then verify offline (the workspace itself stores only the redacted projection and fingerprints):

```sh
python -c 'import json,sys; from mcp_radar.config import receipt_message; sys.stdout.buffer.write(receipt_message(json.load(open("receipt.json")), json.load(open("client.json"))))' | openssl dgst -sha256 -sign policy-private.pem -out receipt.sig
mcp-radar ingest config ./client.json --receipt-path receipt.json --signature-path receipt.sig --trusted-key-path policy-public.pem
```

### 3. Remote OAuth and controlled disposable-VM observation

```sh
mcp-radar ingest endpoint https://your-service.example/mcp --subject team-notes
mcp-radar auth login https://your-service.example/mcp --client-id CLIENT_ID
mcp-radar observe SOURCE_ID --transport streamable-http --auth stored
# Or keep the authorization in memory for this process only:
mcp-radar observe SOURCE_ID --transport streamable-http --auth memory
```

To enumerate a real `stdio` server or observe the behavior of your own fixture in a disposable VM, first issue a grant bound to the digest and an expiry time, then run it, and afterwards reconcile the destruction receipt:

```sh
mcp-radar grant SOURCE_ID --profile linux-stdio --guest-os linux --expires 2027-01-01T00:00:00Z
mcp-radar observe SOURCE_ID --transport stdio --guest-os linux --profile linux-stdio --grant GRANT_ID --runner-socket /path/to/runner.sock
mcp-radar reconcile RUN_ID --runner-socket /path/to/runner.sock
mcp-radar revoke GRANT_ID
```

---

## Decision fields and exit codes

The JSON `action` field carries the recommendation:

- **`action` values**: `review_current` (unwaived medium, high or critical findings), `insufficient_evidence` (a required check is incomplete or failed), `adjust_configuration` (a valid authorization receipt exists, but the configuration must still be checked against it), `use_with_conditions` (explicit startup or usage conditions, or low-severity signals), `no_issue_found` (every recorded check completed with no conditions or findings). Comparisons use `review_upgrade`.
- **`--fail-on` policy** (on `audit`, `inspect`, `observe`, `compare`, `assess` and `report`) chooses how a produced report maps to the exit code:
  - `incomplete` (default): exit `3` when a required check is `partial`, `failed` or not run; otherwise `0`.
  - `review`: exit `1` only when the action is `review_current` or `review_upgrade`; incomplete coverage alone exits `0`. Use this to gate CI on findings that need a human decision.
  - `never`: exit `0` whenever a report is produced.
- **Exit codes**:
  - `0`: report produced and the `--fail-on` policy is satisfied.
  - `1`: with `--fail-on review`, the report needs review.
  - `2`: invalid input, malformed format, or two objects that cannot be compared.
  - `3`: with `--fail-on incomplete` (default), the report was produced but a required check is `partial`, `failed` or not run (typical for first static package audits).
  - `4`: sandbox capability, isolation permission or a valid run grant is missing, or a run awaits cleanup (`cleanup_pending`).
  - `5`: local file system or SQLite I/O failure.

```sh
# CI gate: fail the job only when something needs a human decision
mcp-radar audit --kind pypi mcp-server-fetch --fail-on review -o reports/fetch.json
```

---

## Real-world benchmark

[`benchmarks/corpus.json`](benchmarks/corpus.json) lists a fixed set of popular public MCP servers: npm packages, PyPI packages, Docker images and remote URLs. [`benchmarks/run.py`](benchmarks/run.py) audits each one read-only and reports, per input kind, how often the audit acquired the artifact, found tools, found startup conditions, found credential variables and raised review findings:

```sh
python benchmarks/run.py                       # all entries, 4 in parallel
python benchmarks/run.py --only npm-filesystem url-deepwiki
```

Results are written to `benchmarks/results/<date>/` (`SUMMARY.md`, `summary.json` and one JSON report per entry). Yields measure whether evidence was produced, not whether it is correct; spot-check reports against the audited source before quoting them. Compare runs over time to see whether a change improved real-world coverage.

Latest run ([2026-12-12-tool-names](benchmarks/results/2026-12-12-tool-names/SUMMARY.md), 30 entries). Earlier the same day, the [baseline](benchmarks/results/2026-12-12-baseline/SUMMARY.md) was taken before tool names bound to string constants (JS) and enum members (Python) were resolved, and the [intermediate run](benchmarks/results/2026-12-12/SUMMARY.md) before the changes below:

| Kind | Acquired | Tools found (baseline → intermediate → now) | Startup conditions | Credential variables |
|---|---|---|---|---|
| npm | 12/12 | 3/12 → 4/12 → 7/12 | 8/12 | 9/12 |
| PyPI | 7/7 | 2/7 → 4/7 → 6/7 | 4/7 | 6/7 |
| OCI image | 4/4 | 1/4 → 3/4 → 3/4 | 0/4 | 0/4 |
| Remote URL | 4/7 (3 need sign-in) | 4/4 | — | — |

The latest run adds names that are provably bound but not written inline: JS names imported from a sibling module's `export const` (Context7), a `return { tools }` array bound once by `const` (Tavily), FastMCP-TS `server.addTool({ name, execute })` (Firecrawl, whose bundle the lexer now reads through nested template literals), Python `Tool` objects imported across relative imports (`arxiv-mcp-server`), and `self.tool(fn, name=...)` inside a `FastMCP` subclass (`mcp-server-qdrant`). Firecrawl's credential variables (0 → 26) come from the same lexer fix: its environment reads were previously unparsed. Firecrawl ships the same server twice (`dist/index.js`, `dist/server.js`), so its 79 declarations hold 39 distinct names. The proxies `mcp-remote` and `mcp-proxy` still report no tools.

Known gaps: `@playwright/mcp` (tools live in the `playwright` dependency, which is not scanned), `@notionhq/notion-mcp-server` (tools generated from an OpenAPI document at runtime), `@supabase/mcp-server-supabase` (minified tool maps built through helpers), `chrome-devtools-mcp` (tool objects registered in a loop through `tool.name`) and the Go binary in `ghcr.io/github/github-mcp-server` still yield no tool list, because their names are not provably bound in the inspected files.

---|---|---|---|---|
| npm | 12/12 | 3/12 → 4/12 | 8/12 | 8/12 |
| PyPI | 7/7 | 2/7 → 4/7 | 4/7 | 6/7 |
| OCI image | 4/4 | 1/4 → 3/4 | 0/4 | 0/4 |
| Remote URL | 4/7 (3 need sign-in) | 4/4 | — | — |

Known gaps: bundled or minified npm servers (Playwright, Context7, Firecrawl, Supabase and similar) and some Python registration styles (for example `mcp-server-qdrant` and `arxiv-mcp-server`) still yield no tool list.

---

## Tests, builds and evaluation

```sh
# From the repository root (Python 3.12 environment with the grammars/native extras installed)
.venv/bin/python -m unittest discover -s tests -v

# Build the wheel and source distribution
uv build --offline

# Summarize an externally labeled, independently double-reviewed ledger
mcp-radar evaluate ledger.json
```

> The full regression suite currently has `209` tests (2026-12-12, macOS arm64, without the Swift parser installed). All pass; `7` are skipped because they need a dedicated VM, the Swift parser or the PuTTY sample. Results for the original PE and a one-byte-modified copy are in the [Authenticode acceptance record](evidence/acceptance/putty-0.83-pe.json). The packaged CLI located Swift tool declarations and read/write calls inside handlers through the offline inspector; see the [Swift CLI acceptance report](evidence/acceptance/swift-arm64-cli.json). Credential judgments, source locations and same-bytes retests for four real PyPI wheels are in the [PyPI credential blind-test record](evidence/pypi-credentials-2026-12-10/README.md). Existing VM acceptance records and the progress of independent double-review samples are in [ACCEPTANCE.md](ACCEPTANCE.md).

---

## Repository layout and document index

```text
MCPRADAR/
├── src/mcp_radar/               # CLI, workspace and inspector implementation
│   ├── cli.py / commands.py     # audit and all workspace subcommands; exit-code policy
│   ├── summary.py               # plain-language terminal summary of a report
│   ├── pipeline.py              # ingestion, static/remote orchestration and scan assembly
│   ├── acquisition.py / npm.py  # Git / PyPI / npm / OCI pinning and integrity checks
│   ├── artifacts.py             # A–D archives, byte streams, ASAR/MCPB/VSIX and single-file parsing
│   ├── install_conditions.py    # JS and Python startup conditions, cross-file arguments and credential status
│   ├── js_analysis.py / js_grammar.py / native_*.py / mach_signature.py
│   ├── remote.py / auth.py      # E: HTTP/SSE probing, description analysis, 429 retry and OAuth
│   ├── config.py / assessment.py / compare.py / provenance.py
│   ├── isolation.py             # sandbox-exec / bubblewrap / offline Docker isolation
│   └── vm_broker.py / macos_broker.py / workspace.py / report.py
├── tests/                       # unit, contract, format-budget and VM acceptance tests
├── benchmarks/                  # real-world corpus and yield runner
├── evidence/                    # per-version blind-test reports, format and resource budget measurements
├── examples/                    # sample outputs and Linux / macOS ARM64 VM records
├── docs/MACOS_RUNNER.md         # Apple Silicon Tart disposable-VM guide
├── RUNNER.md                    # isolated runner protocol and host preparation
├── ACCEPTANCE.md                # engineering acceptance matrix against the MVP plan
├── PRODUCT-EXPECTATIONS.md      # product expectations, blind-test statistics and acceptance baseline
├── AISS-Radar-MCP-MVP-Plan.md   # product and engineering design plan
├── AISS-Radar-MCP-Tech-Stack.md # technology stack and dependency boundaries
├── VALIDATION.md                # v0.2.0 historical baseline acceptance record
└── Dockerfile.inspector         # offline static-parsing container definition
```

---

## License

The project's own code, analysis rules and test cases are released under the [MIT License](LICENSE); the bundled Unicode confusables table keeps its own license. No competing tool is a runtime or installation dependency of MCPRADAR.
