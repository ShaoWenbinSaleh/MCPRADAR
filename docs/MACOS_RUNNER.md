# macOS Guest Runtime Observation

The built-in macOS provider uses Tart and Virtualization.framework on Apple Silicon. Before running you need a dedicated, clean, stopped ARM64 macOS test image that you are licensed to use, the Tart guest agent, a working /usr/bin/python3, and configured privilege dropping inside the guest. The macOS baseline's disk, NVRAM and configuration statistics are included in imageSeal. Only synthetic test data goes into the template. The image, Tart and Node are provided by the operator; the repository distributes an independent Python implementation and in-house test fixtures under MIT. Tart 2.42.0 is an executable the operator installs separately, licensed under FSL-1.1-ALv2. [Tart quick start](https://tart.run/quick-start/) · [Tart 2.42.0 license](https://github.com/openai/tart/blob/2.42.0/LICENSE) · [Apple macOS software license](https://www.apple.com/legal/sla/)

## Preparing the local runner

Set TART_HOME and the parent directory of the Unix socket to 0700. Tart must support exec and --net-fd, and must disable USB, audio, graphical windows, keyboard and mouse, and the clipboard. The dedicated directory is independent of other Tart workspaces. Create a local base VM once from a trusted pinned OCI digest, keeping its exact origin, or use a dedicated test template your organization has verified:

```sh
export TART_HOME=/private/tmp/my-mcp-radar-tart
mkdir -m 700 "$TART_HOME"
tart clone ghcr.io/cirruslabs/macos-sonoma-base@sha256:e2ebdfc4d354b336fe00d729c11a8136a019b8046f41cc183a2fe51b85d18f49 radar-clean
python -m mcp_radar.macos_broker --home "$TART_HOME" --seal radar-clean
```

Define a separate profile for each operation in a JSON file with mode 0600. Replace the string placeholders below with real values.

```json
{
  "macos-runtime": {
    "guestOS": "macos",
    "mode": "runtime",
    "format": "native",
    "baseVM": "radar-clean",
    "imageSeal": "BASE_SHA256",
    "artifactSha256": "FIXTURE_SHA256"
  }
}
```

For stdio, set mode to stdio. format supports native, python, and npm packages with a single JS entry and no external dependencies. An npm profile additionally needs nodeExecutable (the absolute path of an operator-provided single-file macOS ARM64 Node) and nodeSha256. All targets and the optional Node runtime are sent into the private clone over the virtio control channel, and their digests are checked inside the guest. Inside the guest, npm reads only the manifest and bin through an allowlist; skipped install hooks downgrade the result to partial coverage.

```sh
mkdir -m 700 /private/tmp/mr-owner-socket
python -m mcp_radar.macos_broker --home "$TART_HOME" --tart /path/to/tart.app/Contents/MacOS/tart --socket /private/tmp/mr-owner-socket/mac.sock --profiles /path/to/profiles.json
```

From an initialized workspace, register the in-house test program with ingest, then run operations with grant and observe:

```sh
mcp-radar grant SOURCE_ID --guest-os macos --mode runtime --profile macos-runtime --expires 2027-01-01T00:00:00Z
mcp-radar observe SOURCE_ID --transport runtime --guest-os macos --profile macos-runtime --grant GRANT_ID --runner-socket /private/tmp/mr-owner-socket/mac.sock
mcp-radar reconcile RUN_ID --runner-socket /private/tmp/mr-owner-socket/mac.sock
```

## Evidence and cleanup

Each operation copies a dedicated APFS clone from the verified local template and allocates 2 vCPUs and 4 GiB of memory. The guest NIC is connected to a private Unix datagram socketpair whose other end has no bridge, IP forwarding or network service. Commands and artifacts travel over a virtio socket. The runner disables shared directories, hardware input, audio, USB and the clipboard; inside the guest it first checks the system type, ARM64 and the VirtualMac model, then drops the target's privileges to nobody.

Tool enumeration only performs initialize, initialized and the corresponding list requests. The controlled behavior fixture reads fixture-input.bin in its working directory through the --owned-read entry and sends its SHA-256 to the guest loopback collector named by MCP_RADAR_FIXTURE_PORT. Each run uses independent random content. The evidence lists the read proof, the actual TCP accept, the exit code, the guest version, the architecture and the image seal. This is operation-level observation of an in-house fixture; it does not provide system-call auditing of arbitrary processes.

The watchdog independently checks the grant's deadline and the control-pipe heartbeat. On loss of contact or expiry it ends the Tart process and deletes this run's clone. The broker records a destruction receipt only after the VM has exited and the clone directory is gone. reconcile can re-check it against the same provider that started the task. Runs without a receipt stay cleanup_pending.

## Re-running the repository acceptance

On an Apple Silicon development machine, compile a Mach-O from the same Go source file and build a tgz from the same npm fixture. The commands below only produce test inputs. Compute SHA-256 for both artifacts and configure the three profiles macos-stdio, macos-runtime and macos-npm. For the abnormal-exit branch, define another stdio profile for the same native artifact that pins `"arguments":["--early-exit"]` in the trusted configuration.

The opt-in test also supports its default `tests/fixtures/owned_macos_fixture.py` when `MCP_RADAR_MAC_TEST_NATIVE` is unset. For that fixture use `"format":"python"` in both macos-stdio and macos-runtime and set `artifactSha256` to `c8f43e9edfb80ac02699a2568830520a1c1beb385106cb9832c6e7f7dc5c911b`. Verify the current file using `shasum -a 256 tests/fixtures/owned_macos_fixture.py`. The image seal must come from the actual prepared base VM. Historical native artifact and image digests below remain tied to their recorded observations.

```sh
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /tmp/macos-radar-notes tests/fixtures/linux-vm-notes/main.go
python tests/fixtures/linux-vm-notes/build.py /tmp/macos-radar-notes.tgz
shasum -a 256 /tmp/macos-radar-notes /tmp/macos-radar-notes.tgz
export MCP_RADAR_MAC_TEST_SOCKET=/private/tmp/mr-owner-socket/mac.sock
export MCP_RADAR_MAC_TEST_NATIVE=/tmp/macos-radar-notes
export MCP_RADAR_MAC_TEST_NPM=/tmp/macos-radar-notes.tgz
PYTHONPATH=src python -m unittest discover -s tests -p test_macos_provider.py -v
```

At each start the guest queries the actual number of virtiofs mounts and the number of IPv4/IPv6 default routes. Any shared mount refuses execution. Route counts and the host's NIC attachment configuration are recorded separately; an IPv6 scoped default route alone does not prove public egress exists.

## Verified guests

On 2026-12-04, macOS Sonoma 14.8.7 (VirtualMac2,1, arm64) was started on Apple Silicon. An in-house Mach-O and npm package were both registered and authorized through the regular CLI, negotiated MCP 2025-11-25 in separate fresh clones and published the same vm_echo. The two complete object lists are equal, with artifact digests bound separately. npm used an offline standalone bin with no external dependencies, and the runner recorded installScriptsExecuted=false. [Mach-O list](../examples/acceptance-macos/macos-stdio.json) · [npm list](../examples/acceptance-macos/macos-npm.json)

The controlled operation on the same Mach-O recorded PID 560 starting and exiting (status 0), a matching digest of the newly generated test file, and an in-guest TCP connection actually received on port 49152. All three observations obtained destruction receipts. The guest had no virtiofs mounts, an IPv4 default route count of 0 and an IPv6 default route count of 4; the NIC on the host is connected only to a non-forwarding Unix datagram endpoint. The origin check covers all 94 system-disk segments of the pinned list, the configuration and NVRAM. [Native behavior evidence](../examples/acceptance-macos/macos-runtime.json) · [Destruction receipts](../examples/acceptance-macos/macos-receipts.json) · [Image verification](../examples/acceptance-macos/image-origin.json)

A controlled early exit keeps the vm_echo already obtained and locates the gap at prompts/list. When a Windows grant is sent to the macOS provider, the report records requestedGuestOS as windows and the runtime layer returns not_run. When the test broker was force-killed after Tart reported the guest as running, the CLI first received cleanup_pending, the independent watchdog deleted the clone, and the restarted broker returned the destruction receipt for the same runId. [Early exit](../examples/acceptance-macos/macos-early.json) · [Platform refusal](../examples/acceptance-macos/macos-platform-refused.json) · [State at forced stop](../examples/acceptance-macos/macos-termination.json) · [Interrupted report](../examples/acceptance-macos/macos-broker-interrupted.json) · [Receipt after restart](../examples/acceptance-macos/macos-recovered-receipt.json) · [11-test record](../examples/acceptance-macos/environment.json)
