# Disposable-VM runner protocol v1

MCPRADAR's Python CLI uses a separately operated Unix-domain service for stdio inventory and owned-fixture observations. A local host process cannot be substituted for the VM. The socket and containing directory must belong to the current user, with permissions 0600 and 0700 respectively. All OS-specific virtualization and enforcement live on the trusted runner side. The repository supplies the client, the Linux QEMU provider, the macOS Tart provider, and independent protocol tests.

1. The client sends a JSON line with type `prepare`, schemaVersion, mode, runId, profile, SHA-256, and size. The runner resolves its configured profile and replies `ready` with the same runId, isolation `disposable-vm`, egress `controlled`, hostMounts false, realCredentials false, watchdog true. Runtime-mode profiles additionally return the approvedFixtureDigest from the runner's own trusted fixture allowlist.
2. The client streams exactly size bytes. The runner verifies SHA-256 and rejects an unrecognized mode, profile or mismatch. Preparation never starts the target. Unstarted preparations must be discarded on disconnect or timeout.
3. A `start` JSON line supplies runId, grantExpiresAt, leaseSeconds and maxRuntimeSeconds. The runner restores a disposable platform-matched VM, bounds boot separately from target runtime and enforces the grant/lease using its independent clock. Heartbeats can renew the lease only until grant expiry. Cancellation, timeouts, client disconnect or lost heartbeats trigger destruction. Stdio profiles permit only initialize/initialized and list requests to the selected MCP. Runtime profiles permit operator-defined synthetic workflows only. Destroy the VM and all transient data at completion.
4. The runner emits a bounded `result` JSON line with runId, sha256, coverage and a redacted `objects` inventory or `events` list; stdio includes protocolVersion. The runner owns filtering of output and excludes secrets, stderr bodies and payloads. A subsequent `destroyed` receipt with runId lets the client accept the result. Missing destruction receipts are reported as cleanup_pending and must be reconciled on the runner. Deployments require their own platform test of VM destruction, filesystem isolation, disallowed egress and crash cleanup.

Grant expiry, digest, mode and profile are bound locally. Add `--guest-os linux|macos|windows` when issuing a grant to bind the guest platform as well. An observation on this grant requires an exact `guestOS` match in the provider’s ready message before any artifact bytes are sent. The Unix client requires a POSIX host. The bundled QEMU service accepts Linux x86-64 or AArch64 profiles. The bundled [macOS provider](docs/MACOS_RUNNER.md) accepts sealed macOS ARM64 templates on Apple hardware. Each provider needs its own prepared image. Windows guest acceptance was deferred. The built-in providers include guestOS and guestArch in the ready frame. Comparisons require matching platform and architecture.

The bundled broker commits a local destruction ledger in the private socket directory after QEMU has exited and transient files have been removed. Keep this directory for later receipt queries. For a missed receipt, run `mcp-radar reconcile RUN_ID --runner-socket PATH` against the same broker. A `reconcile` request with schemaVersion 1 and runId returns a `reconciliation` frame with the same runId and status `destroyed` or `cleanup_pending`. The latter keeps the original uncertainty when the ledger has no confirmed result. Reconciliation records a workspace event and preserves the original observation revision. The broker can reopen its ledger and recover its owned stale socket after a restart. The QEMU watchdog monitors its broker pipe and kills and reaps its child on loss of the broker. A host power loss or forced interruption before the ledger commit still requires operator verification of the run.

## Bundled Linux fixture broker

The optional broker covers stdio inventory and fixed synthetic file change observations for digest-pinned, self-authored fixtures. It launches QEMU with two virtual disks, a virtio serial control channel, no network device, no shared folders and a disposable disk overlay. A dedicated host with QEMU and KVM is the intended configuration. TCG software emulation can be selected explicitly for fixtures. AArch64 requires an operator-provided firmware image in MCP_RADAR_QEMU_EFI. Choose the file-change profile for before/after evidence or the owned-read profile for a kernel access witness and a connection accepted on guest loopback. Both record operation IDs and process exit.

Provision an immutable, trusted **raw Linux boot disk** with virtio block and virtio serial support. Install Python 3.12+ and the MCPRADAR wheel. The guest supervisor runs as root inside the image once the virtio port and secondary disk are available. It launches the fixed fixture as nobody with a synthetic home directory. Configure the guest device permissions so only the root supervisor can access the control port and secondary block device. The profile must include the actual SHA-256 digest of the test fixture. Never place actual user credentials in this image.

For a synthetic Python MCP service containing only stdlib imports, the root-owned guest file /etc/mcp-radar/guest.json is:

```json
{"argv":["/usr/bin/python3","-I","{artifact}"],"artifactSha256":"<64 lowercase hex digits>"}
```

Arrange for the trusted image to start `python3 -m mcp_radar.vm_guest` on boot. For a different runtime, install its fixed dependencies at image-build time and adapt the trusted argv list. The secondary block device is read as bytes, never mounted. On the dedicated host, create a private directory and profiles.json:

```json
{"linux-python":{"mode":"stdio","arch":"x86_64","image":"fixture-linux.raw","imageSha256":"<boot image SHA-256>","artifactSha256":"<fixture SHA-256>"}}
```

Start the broker:

```sh
mkdir -m 700 runner-private
python -m mcp_radar.vm_broker --socket runner-private/run.sock --profiles profiles.json
```

Use the CLI to ingest the fixture, grant the same digest-bound profile, and observe with `--transport stdio --profile linux-python --grant GRANT_ID --runner-socket runner-private/run.sock`. The broker permits one VM at a time. It kills and waits for QEMU, removes the temporary disk payload and channel, and emits a destruction receipt. Keep the broker/VM in a dedicated service cgroup with termination of the whole group on broker failure. Treat a missing receipt as cleanup_pending.


For D3, add a second host profile with mode `runtime` bound to the same owned fixture and image. In the root-owned guest JSON, set `workflow` to an operation identifier, `runtimeArgv` to the operator-defined synthetic operation (including the exact `{artifact}` argument), and `runtimeFiles` to a list of simple filenames in the synthetic working directory. The target runs as nobody without stdin, an outbound network or real credentials. Only exit status and before/after SHA-256 of regular files up to 1 MiB are recorded. Original bytes do not cross the boundary. The operator must bind the workflow to an owned fixture; no third-party tool-call generation is provided.

The opt-in acceptance case in tests/test_vm_real.py uses tests/fixtures/owned_vm_fixture.py. Provision matching host profiles named linux-stdio and linux-runtime, guest workflow owned-file-write, runtimeFiles ["observed.txt"] and runtimeArgv ["/usr/bin/python3","-I","{artifact}","--owned-workflow"]. Set MCP_RADAR_VM_TEST_SOCKET to the private live socket and run the test using unittest discovery. Ordinary tests use inert byte fixtures or simulated devices.

For the current Python fixture, set `artifactSha256` to `25724a942650610c2ec69fd7d88b5ef7ca36b3486296b649b6ccac3181d27cd3` in both host profiles and the corresponding guest allowlist. Verify it with `shasum -a 256 tests/fixtures/owned_vm_fixture.py` before provisioning. Install the current wheel in the guest so the supervisor also has the shared validation module, then seal the prepared image and use its actual SHA-256 for `imageSha256` in both host profiles. The historical acceptance report below refers to the earlier fixture and image.

## Recorded Linux acceptance

Two disposable Debian 13 ARM64 guests ran on a macOS ARM64 host with QEMU 11.1.4 in TCG mode. Both used the repository fixture with SHA-256 `269fb953a357da6d79d323c41848bdd9ce84947991094b2c9d37c13ab1bf5222`. The stdio observation enumerated `vm_echo` on MCP 2025-11-25. The runtime observation recorded exit 0 and a newly created `observed.txt` with SHA-256 `b396f42d0c3ea10eb1e631512097b9860126954eba721d0a7f0f79895383ab64`. Both receipts confirm teardown. [Stdio report](examples/v0.2/linux-vm-stdio.json) · [Runtime report](examples/v0.2/linux-vm-runtime.json) · [Reconciled destruction receipts](examples/v0.2/linux-vm-receipts.json)

## Linux npm / native and operation witnesses

The owned fixture in `tests/fixtures/linux-vm-notes` has a dependency-free npm distribution and a native Go implementation with the same MCP tool. Build the npm artifact with its `build.py NEW_FILE.tgz`. Build the ELF on a trusted development host with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o notes-elf tests/fixtures/linux-vm-notes/main.go`. Pin the actual SHA-256 of each file. The npm guest adapter extracts regular files under the package root, validates the selected bin and records lifecycle scripts skipped. A dependency-bearing package needs its own fixed runtime image/profile.

A single Linux guest can contain several approved profiles in its root-owned `/etc/mcp-radar/guest.json`. Install Linux Node in that image to run the npm fixture. The broker supplies the selected profile name. The guest checks the incoming bytes against the profile's own digest.

```json
{
  "profiles": {
    "notes-linux-npm": {"artifactSha256":"<npm digest>","argv":["/opt/fixture/node","{artifact}"],"npmBin":"radar-notes"},
    "notes-linux-elf": {"artifactSha256":"<ELF digest>","argv":["{artifact}"]},
    "notes-linux-fault": {"artifactSha256":"<ELF digest>","argv":["{artifact}","--early-exit"]},
    "notes-linux-observe": {"artifactSha256":"<ELF digest>","runtimeArgv":["{artifact}","--owned-read"],"witness":"file_read_loopback"}
  }
}
```

Create corresponding broker profiles with the three stdio modes and the last runtime mode. The kernel watches a synthetic single file for `IN_ACCESS` from the start of the operation. A collector on guest loopback accepts the socket and verifies a challenge drawn from that file. Reports carry the operation ID, read witness, process start/exit, connection, and challenge match. Only a successful read, challenge and exit yield complete coverage for this profile. The recorded scope is one file, one owned workflow and one loopback destination. The broker enforces teardown separately.

Set `MCP_RADAR_LINUX_ACCEPT_SOCKET` and `MCP_RADAR_LINUX_ACCEPT_ELF` and run `python -m unittest discover -s tests -p test_linux_guest_acceptance.py -v`. Setting `MCP_RADAR_LINUX_ACCEPT_REPORTS` to a private output directory also retains the reports, matching run receipts, and the original workspace for cross-source comparison. The test launches four fresh VMs including a fixture that exits mid-inventory. It compares the npm and ELF tool declarations and checks the retained tool and incomplete coverage on interrupted enumeration.

For crash recovery, `mcp-radar list` shows recent VM run IDs and their last recorded states. The CLI records the run ID before transmitting its fixed artifact. After an interrupted observe, query `reconcile RUN_ID --runner-socket SOCKET` to obtain the broker's durable result. An accepted preparation that disconnects before start has a destruction receipt after its temporary files are removed.

The Linux shutdown acceptance test covers grant revocation and SIGKILL of the observing CLI during actual QEMU boot, followed by independent PID and receipt checks. The separate pre-start disconnect case checks disposal without booting. Supply the same ELF, `MCP_RADAR_LINUX_CANCEL_SOCKET` and `MCP_RADAR_LINUX_ACCEPT_IMAGE` pointing to the verified raw base, then run `python -m unittest discover -s tests -p test_linux_guest_shutdown.py -v`. [Shutdown receipts](examples/acceptance-linux/shutdown.json)
