# MCPRADAR 0.2.0 Acceptance Record

This page keeps the 0.2.0 results. Current retest results for each work order, transport and guest are in the [item-by-item acceptance table](ACCEPTANCE.md).

Verified on 2026-12-04 on an Apple Silicon Mac with Python 3.12.14. Public registry samples were collected over the network, and in-package checks ran in a read-only offline parser. The installed version used a temporary virtual environment and was started from a working directory outside the repository. The table records reproducible inputs, evidence and coverage boundaries.

| Type | Input and measurement | Evidence and boundary |
|---|---|---|
| A Source | Official MCP Go SDK v1.0.0, pinned commit 1c3f38f777421774329bc81aefec0e8c0caffdb0. The whole repository has 45 tool declarations; checking examples/server alone finds 34. In-house read/write pairs for Go, Rust and Swift verify tools, handlers and call locations | [Pinned commit audit](examples/v0.2/git.json). Indirect calls and dynamic registration have coverage gaps |
| B Distribution packages | npm @modelcontextprotocol/server-filesystem@2.4.1 verifies package integrity, Sigstore provenance and repository association; release source attribution is partial. PyPI mcp==1.12.0 verifies the wheel RECORD. The official Docker hello-world fetches the amd64/arm64 manifests, and the installed version also saves a linux/arm64 report | [npm](examples/v0.2/npm.json) · [wheel](examples/v0.2/pypi.json) · [OCI](examples/v0.2/oci.json). The public OCI sample verifies the distribution format; actual MCP registration is verified with in-house samples |
| C Extensions | An in-house MCPB parses the Node startup entry and the read_note declaration. DXT compatibility, a VSIX with a missing entry and the relationship between an embedded ASAR and external members each have fixed samples | [MCPB](examples/v0.2/extension.json). Only unpacked members that are provided can be associated |
| D Native and single-file | The actual /usr/bin/true is sliced by Mach-O architecture; an ELF build ID and PE unsigned, intact signature and broken-after-modification signature are each verified. PyInstaller, Bun, pkg, nexe and Nuitka have layout or structure samples | [Native programs](examples/v0.2/native.json). Unpacking depth depends on the specific layout. Nuitka provides native-layer evidence. Authenticode integrity is recorded separately from system publisher trust and online revocation |
| E Remote | Only an in-house MCP URL is provided. Three requests (initialize, the initialized notification and tools/list) obtain the tool declarations, and the report locates a credential-like parameter in the schema. Legacy SSE and local OAuth registration/refresh branches are also tested | [First URL](examples/v0.2/url.json). No source code or version baseline is needed, and business tool calls are zero. No real third-party account was used for browser authorization |
| F Deployment | The local configuration keeps the npm package spec and declared directories; a fake secret placed in each of six locations yields zero hits in SQLite, the projection and HTML. Signed effective receipts, expired receipts and missing receipts are each verified | [Configuration audit](examples/v0.2/config.json). This sample has only deployment declarations, so effective authorization is unknown |

## Transports and isolation

- **Streamable HTTP and legacy HTTP+SSE** complete initialization, object enumeration and error branches against in-house loopback services. HTTP 401 does not trigger a downgrade retry.
- **stdio** runs a disposable Debian 13 ARM64 guest in an independent QEMU 11.1.4 process. The business list contains only vm_echo. The report includes the input digest, negotiated protocol version, object declaration fingerprints and destruction status. [Real stdio report](examples/v0.2/linux-vm-stdio.json)
- **Controlled behavior test** uses the same in-house fixture; the guest has no network card or host shared directory. owned-file-write returns exit code 0, and observed.txt goes from absent to a file with a fixed SHA-256; the CLI receives a destruction receipt that can be queried. [Real behavior report](examples/v0.2/linux-vm-runtime.json)
- Linux ARM64 software emulation is verified. macOS and Windows guests need matching runners, images and test resources; neither had real guest acceptance. Linux KVM acceleration, Linux bubblewrap and the Windows Docker static-parsing backend were not integration-tested on this machine. The current Linux behavior configuration observes only pre-specified synthetic file changes and process exit; system-wide file reads, process trees and network event tracing are not deployed.
- Operational prerequisites, approval, expiry, revocation, independent supervision and receipt reconciliation are in the [runner guide](RUNNER.md).

## Engineering checks and product metrics

- After installing the final wheel, 90 tests were run. In a normal run 89 pass and 1 dedicated-runner test is skipped conditionally; that test was run separately on the dedicated runner, actually starting a Linux guest twice and passing its assertions. [Destruction receipts](examples/v0.2/linux-vm-receipts.json)
- Local contracts cover historical version comparison, cross-identity incomparability, pagination gaps, baseline isolation, concurrent reviews, takeover after a forced stop and rejection of late writes. Backup and restore check report revisions, input digests, private directory permissions and invalidation of run grants.
- Chromium 141 opened the CLI's real npm report and review revision through file://, confirming that the expected CSS applies, HTML tags in review text are shown literally and there are zero external requests.
- Regular tests run with python -m unittest discover -s tests -v. Real VM regression additionally needs MCP_RADAR_VM_TEST_SOCKET. Pointing MCPRADAR_TEST_SIGNED_PE at your own signed PE reruns the before/after-modification signature checks.
- These results measure engineering coverage. The independent held-out set and real team pilots still lack review data; accuracy, recall and the product release threshold have not been accepted.

## PyPI credential classification regression

Six batches of source verification records cover 21 pinned wheels. Prepare the wheels for the versions in each batch's samples.json and pass their directory as the argument; the command uses the scanner in the current Python environment. From the repository source, run it from the project root:

```sh
PYTHONPATH=src python tests/acceptance/verify_pypi_credentials.py /path/to/wheels
```

The script first checks SHA-256, then scans statically through the CLI and checks RECORD. Per package it compares the requirement status of credential environment variables and the recorded usage conditions (for example Todoist's two fallback sources: the runtime token and the configuration file), the category of ordinary environment settings, and each tool's credential-like parameters and whether they are required. It also compares startup conditions item by item and checks that every structured condition appears in the user-visible condition summary. Missing inputs, digest mismatches, omitted conditions or classification changes all make the command return non-zero. Expected results come from the six batches of existing audit reports, and adding or removing a recorded entry prompts a review. [Regression entry point](tests/acceptance/verify_pypi_credentials.py)
