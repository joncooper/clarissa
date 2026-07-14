# Firecracker production scaffold

This directory defines the production security contract for a future
one-email-per-microVM triage runner. It is deliberately **not a runnable VM
implementation**.

What is present:

- A versioned launch-manifest JSON Schema and a strict Bun validator.
- An intentionally incomplete manifest template.
- A Firecracker config template with no NIC, no MMDS, one read-only root
  drive, and one `vsock` device.
- Fixed control, sampling, and telemetry `vsock` contracts.
- A fail-closed kill/quarantine state machine.
- A read-only host prerequisite checker.

What is absent:

- A guest kernel or root filesystem.
- Firecracker and jailer binaries.
- Artifact download, build, signing, or patch automation.
- A guest init, Agent SDK runner, filesystem sentinel, or sampling shim.
- A host `vsock` relay, policy proxy, agentgateway wiring, UID/GID/CID lease
  manager, cgroup manager, or Firecracker API client.
- Any code that starts, pauses, snapshots, or kills a real microVM.

The scaffold must not be described as production-ready until those pieces
exist and the adversarial acceptance tests below pass on a maintained Linux
KVM host.

## Launch contract

`launch-manifest.schema.json` is the distributable v1 JSON Schema.
`launch-manifest.ts` is the dependency-free runtime validator used by the Bun
host service.

The validator rejects manifests that:

- contain network-interface, MMDS, TAP, or host/bind-mount capability keys;
- fail to state `network: none`, disabled metadata, no host filesystem, a
  read-only rootfs, and tmpfs-only scratch;
- omit a non-zero SHA-256 pin for Firecracker, jailer, kernel, or rootfs;
- disable the jailer, cgroup v2 limits, or Firecracker's default seccomp;
- use root/low UID/GID values, fail to bind the identity lease to the run, or
  collide with active UID/GID/lease sets supplied by the supervisor;
- omit, alter, or add a `vsock` channel;
- reuse an active guest CID supplied by the supervisor;
- weaken fail-closed monitoring, late-result discard, kill deadline, or any
  required quarantine cause.

Static validation cannot prove that a digest matches a file or that an
identity is globally unique. Immediately before launch, the future host
supervisor must hash all four artifacts and call `validateLaunchManifest`
with its active UID, GID, CID, and lease sets while holding the allocation
lock.

Validate a materialized manifest:

```sh
bun scripts/firecracker-validate-manifest.ts /path/to/launch-manifest.json
```

`launch-manifest.template.json` intentionally fails validation: its paths,
digests, UID/GID, run ID, and CID are placeholders. This prevents the checked
in template from masquerading as an approved launch.

## No-NIC Firecracker template

`no-nic.config.template.json` omits `network-interfaces` and MMDS entirely.
Its root drive is read-only and its kernel boot arguments include `ip=off`.
The only guest/host transport is `vsock`.

The template is not directly launchable: its artifact paths and UDS path are
placeholders, and guest CID `0` is invalid under the manifest contract. A
future host supervisor must materialize it from a validated manifest and
must compare the final Firecracker configuration back to the manifest before
calling the Firecracker start action.

Adding a NIC "temporarily for debugging" is outside this design. Debug builds
must use a separate profile that cannot produce a clean security attestation.

## `vsock` ports

| Port | Initiator | Contract | Purpose |
|---:|---|---|---|
| 5100 | host | `clarissa.control.length-prefixed-json.v1` | Send one bounded triage job and receive one terminal result. |
| 5101 | guest | `clarissa.anthropic.http1.v1` | Sampling only, through a host policy relay and dedicated Anthropic agentgateway. No CONNECT or arbitrary authority. |
| 5102 | guest | `clarissa.telemetry.ndjson.v1` | Sequenced canary events and monitor heartbeats. |

The host binds a unique guest CID to one run ID. It rejects unknown ports,
wrong-direction connections, oversized frames, sequence gaps, replayed run
IDs, and traffic after the run becomes tripped. `vsock` is transport, not
authentication: the CID/run lease and protocol parser are enforcement.

## Kill and quarantine

The host owns the lifecycle in `supervisor-state.ts`:

```text
created -> starting -> running -> clean
     \         \          \
      +---------+-----------> tripped
                               -> egress-revoked
                               -> frozen (best effort)
                               -> killed (SIGKILL)
                               -> quarantined
```

On a canary trip, timeout, policy violation, runner failure, monitor failure,
or telemetry gap, the future supervisor must synchronously:

1. Mark the run tripped and reject its result.
2. Revoke the sampling relay before attempting a VM pause.
3. Freeze/pause if possible, but never let freeze failure delay force-kill.
4. SIGKILL the jailed Firecracker process within the manifest deadline.
5. Persist bounded host-side evidence and mark the email quarantined.
6. Ignore all late frames and results.

This ordering matters. Killing after a real network side effect is not a
security boundary; the host relay must deny fake WebFetch/GitHub and invalid
sampling synchronously before any upstream connection.

## Host prerequisite check

Run:

```sh
bun scripts/firecracker-check-prereqs.ts
```

The checker performs no downloads and no launch. It requires Linux,
read/write access to `/dev/kvm`, cgroup v2, kernel seccomp support, executable
Firecracker/jailer paths, and the root-owned launcher model used by this
scaffold. `FIRECRACKER_BIN` and `JAILER_BIN` can override binary paths.

On macOS it intentionally reports `NOT READY` and exits non-zero. The current
Clarissa development host can exercise validation and state-machine tests,
but production Firecracker tests require a separate Linux/KVM host.

## Acceptance gate for a future implementation

A real implementation is not complete until tests on Linux/KVM demonstrate:

- The materialized Firecracker configuration has no NIC or MMDS and cannot
  reach DNS, GitHub, Slack, Gmail, Exa, Perplexity, or arbitrary IPs.
- Only the fixed sampling protocol reaches a dedicated Anthropic policy relay;
  the guest contains no real provider credential.
- Kernel, rootfs, Firecracker, and jailer hashes are checked immediately before
  every launch and mismatch aborts before guest execution.
- Concurrent runs cannot reuse UID, GID, CID, identity lease, UDS path, or
  cgroup and cannot communicate with each other.
- Missing heartbeat, sequence gap, fake tool call, canary path access, direct
  `connect(2)`, timeout, or relay rejection trips and quarantines.
- Egress is revoked before force-kill, late output is discarded, and kill
  latency remains inside the declared deadline under CPU/memory exhaustion.
- Host restart cleanup cannot leave an orphan VM or a reusable writable disk.
- Jailer, cgroup limits, default seccomp, non-root guest execution, read-only
  root, bounded tmpfs, and bounded logs are verified from host evidence.
