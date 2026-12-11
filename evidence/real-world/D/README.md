# Family D First Installation Audit · GitHub MCP Server v2.3.0

**This lets you pick the right macOS arm64 file and verify download integrity. Whether to give it a writable GitHub token is still not supported by evidence from the single-file report.** Only the regular member `github-mcp-server` was read from the official GitHub release archive, and only that executable was given to the installed MCPRADAR 0.3.0 for static auditing. The result is `first_seen` with no baseline, exit code 3, top-level `findings=[]` and action `insufficient_evidence`. The program was not started; runtime coverage is `not_run`. [Original report](report.json) · [Independent verification data](upstream-evidence.json) · [Official release page](https://github.com/github/github-mcp-server/releases/tag/v2.3.0)

| Evidence in the original report | Item-by-item check against the actual release | Meaning for a first installation |
| --- | --- | --- |
| 0 top-level findings; `/coverage/binary_capabilities=partial` | `create_or_update_file` (byte offset 9,730,100), `GITHUB_PERSONAL_ACCESS_TOKEN` (10,004,478) and `read-only` (9,677,123) can be located directly in the raw binary. The release README explicitly documents the tool that creates or updates files and the effect of `--read-only`. | Read-only adoption can choose read-only mode per the author's documentation and configure matching token permissions. Strings and documentation only show available configuration and declarations; they cannot prove which tools are enabled this time, the token's actual scope or whether repositories were written. The CLI did not provide these deployment facts. |
| `/source/sha256`, `/details/binary/arch`, `bits` | Independent unpacking yields a 29,106,482-byte 64-bit arm64 Mach-O with file SHA-256 `4d7072dd50e048ce78d919d0d45f66237157d66a3ec67ec8cf2ab137b6f20fc8`, matching the report. The outer tar.gz has its own digest, which can be cross-checked against the official API and line 1 of that version's checksum file. | Lets you pin the exact file and check platform compatibility. Comparing the official release source and archive digest was done by hand; this time the CLI read only the inner file. |
| `/details/binary/codeSignature` | The Mach-O `LC_CODE_SIGNATURE` command at offset 2160 points to the signature blob at offset 28,880,736. The system `codesign --verify --strict` exits 0; `codesign -d --verbose=4` shows 7,051 code-page hashes, an ad hoc linker signature and no Team ID. | The file's embedded page hashes can be verified. Environments that need a Developer ID identity or notarization still lack evidence; the report marks both as `unavailable`. |
| `/details/binary/importedLibraries` | Parsing the Mach-O load commands one by one matches the report's four dependencies exactly: `libSystem.B.dylib`, `libresolv.9.dylib`, CoreFoundation and Security. | Supports checking system dependencies; linking alone cannot show whether repository data was ever sent out or the keychain was used. |

The README inside the package was SHA-256-checked along with the release, and its bytes are identical to the README at the pinned commit. The read-only configuration above comes from that document. Apple notarization lookup, publisher identity verification, a reproducible build from source, and observation of the tools actually loaded and their permissions were not done. [Write tool declaration](https://github.com/github/github-mcp-server/blob/c6b62954c062b3ad779f4e208716e09cb4a723e0/README.md#L1443) · [Read-only mode](https://github.com/github/github-mcp-server/blob/c6b62954c062b3ad779f4e208716e09cb4a723e0/README.md#L1749-L1764)

## How to re-check

The official tar.gz is 9,229,218 bytes with SHA-256 `dbe8322b27ab50af8e378e0ceebabb98512ac481e498bd5d239d95a8c2a8a93e`. After verifying the archive digest, run the commands below from a new empty directory; they write out only the named member as the audit input. [Download the original archive](https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_Darwin_arm64.tar.gz) · [Version checksum file](https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_2.3.0_checksums.txt)

```sh
tar -xOzf github-mcp-server_Darwin_arm64.tar.gz github-mcp-server > github-mcp-server
shasum -a 256 github-mcp-server
mcp-radar audit --kind binary ./github-mcp-server -o report.json
codesign -d --verbose=4 ./github-mcp-server
codesign --verify --strict ./github-mcp-server
```
