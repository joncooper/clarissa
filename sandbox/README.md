# Disposable triage runner scaffold

This directory defines a Docker-based **prototype isolation boundary** for one
mail item per fresh process. It does not claim VM or Firecracker isolation, and
the current classifier adapter intentionally returns `adapter_not_configured`.

## Boundary

The canonical launch policy is `runner-policy.json`. The host launcher converts
it to Docker arguments without invoking a shell. Its enforced properties are:

- immutable image ID/digest and `--pull=never`;
- a deterministic, run-bound container name for each job; `--rm` handles the
  clean path and the host force-removes that exact name on timeout or abort;
- no container network, IPC namespace sharing, ports, added devices, or host mounts;
- read-only image filesystem with only bounded, `noexec` tmpfs at `/tmp` and `/run`;
- numeric non-root user, all Linux capabilities dropped, and no-new-privileges;
- CPU, memory, process, file descriptor, core dump, and wall-clock bounds;
- no host environment forwarding and no credentials in the image or launch policy;
- Docker logging disabled; the coordinator receives attached streams directly.

This prototype still depends on the Docker daemon and host kernel. A container
escape or a compromised Docker daemon is outside this boundary. `--network=none`
also means the scaffold cannot call Anthropic. A later sampling transport must be
an explicitly mediated socket or stronger VM transport; arbitrary network must
not be enabled to make the SDK work.

## Wire protocol

The runner accepts exactly one newline-delimited JSON `job` frame on stdin,
followed by EOF. It emits sequenced NDJSON frames on stdout:

1. `ready`
2. zero or more `event` frames
3. exactly one `result`
4. exactly one `complete`

Stdout and stderr are captured under hard byte caps and scanned for literal,
encoded, JSON-semantic, and split string-leaf canaries before anything is
accepted. Raw stderr and the raw frame list are never returned. Success exposes
only bounded byte counts, SHA-256 diagnostics, the validated terminal result,
and completion frame. The command-line projection also omits the guest result
payload; failures print a fixed message rather than guest-controlled text.
Input and output frames are size-limited. Run IDs and monotonically increasing
sequence numbers prevent accidental cross-run or partial-stream acceptance.

The guest writes each `event` frame when the adapter emits it instead of
buffering events until the adapter returns. The host scans and parses those
frames while the process is running and immediately aborts on the reserved
`trip.*` prefix. Host callbacks receive only the event name plus bounded detail
length/digest metadata, never raw guest detail. Adapters must await the event
callback before continuing sensitive work.

All stdout data is still **untrusted guest output**. A reported trip can close
the gate, but silence or a claimed clean event can never open it. In particular, `complete` means
only that the guest finished its stream. It is not evidence that filesystem,
process, or network monitoring was complete. The host gate must combine this
stream with independently collected, gap-free monitor evidence before accepting
a result.

## Static/local validation without Docker

```sh
bun test test/sandbox-runner.test.ts
bun run scripts/sandbox-runner.ts --dry-run --image sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

The dry run prints the exact argv vector and does not contact Docker.

## Optional local image build

Build from the repository root so only the runner subdirectory is copied:

```sh
docker build --file sandbox/runner.Dockerfile --tag clarissa-sandbox-runner:dev .
docker image inspect --format '{{.Id}}' clarissa-sandbox-runner:dev
```

Copy the printed `sha256:...` image ID into the launcher. Mutable tags are
rejected. The runtime base tag in the Dockerfile is versioned but must be pinned
to a reviewed multi-platform digest before this image is promoted beyond local
prototype use.

Prepare a single NDJSON job and pipe it over stdin; do not put mail content in
command arguments or environment variables:

```sh
bun run scripts/sandbox-runner.ts --image sha256:REPLACE_WITH_64_HEX_DIGEST < job.ndjson
```

Until a classifier adapter is installed, the guest emits a `trip.*` frame and
a framed `failed` response with exit status 78. The host launcher aborts as soon
as it sees that trip and rejects all output from any non-zero or timed-out run;
this is intentional fail-closed behavior.
