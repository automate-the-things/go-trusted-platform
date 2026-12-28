# Workload Attestation

> **Status: REFERENCE** · Last verified: 2026-12-27
> How workloads are measured; [architecture.md](architecture.md) is normative.

Two pieces of code measure workloads, and they do not share a log:

| Piece | Package | Used by `platformd` |
|---|---|---|
| Container attestor | `pkg/compute/container` | Yes. It measures every container the orchestrator launches on a host with a TPM. |
| Workload chain | `pkg/attestation/workload` | No. It is a library; no daemon path imports it, and VM boots are not measured into it. |

Both extend PCR 14 by default. PCR 10 is the kernel's IMA PCR and is never
extended by the platform.

## Container Workload Attestation

### Container Attestation Flow

On a host with a TPM and a supported container runtime, the orchestrator measures
each container in this order:

1. The launch configuration is derived once, and the container is created from
   it. It does not run yet.
2. The image reference is resolved to its content digest, and the launch
   configuration is hashed into `ConfigDigest`.
3. A `container_create` entry with both digests is extended into the PCR and
   appended to the log. When step 2 or 3 fails, the container is removed and the
   call returns `UnmeasuredLaunchError`.
4. A `container_start` entry is extended and appended **before** the container
   runs. When this fails, the container is not started and the call returns
   `UnmeasuredLaunchError`.
5. `container_stop` and `container_remove` entries follow at the end of its life.
   They are made after the fact: a failure is logged and the call succeeds.

The PCR is extended before the entry is appended. An extension with no entry
makes a later replay fail; an entry with no extension is never written.

On a host with a TPM but no supported container runtime, every launch is refused.
On a host without a TPM, containers run and are not measured.

`platformd` keeps the log in memory. A restart of the daemon starts an empty log
while the PCR keeps its value, so the replay no longer matches the PCR until the
host boots again. `OrchestratorConfig.MeasurementLogPath` makes the orchestrator
write its log to a file when it closes; `platformd` does not set it.

### MeasurementEntry

| Field | Contents |
|---|---|
| `ContainerID`, `ContainerName` | The container |
| `Timestamp` | When the entry was made |
| `EventType` | See the table below |
| `Image` | The image reference |
| `ImageDigest` | The image content digest (create entries) |
| `ConfigDigest` | The launch configuration digest (create entries) |
| `CumulativeHash` | The entry hash |
| `Description` | Text for people |

| `MeasurementEventType` | Recorded |
|---|---|
| `container_create` | When a container is created |
| `container_start` | Before a container starts |
| `container_stop` | When a container stops |
| `container_remove` | When a container is removed |
| `container_exec`, `config_change` | Valid values; the orchestrator does not record them |

### Computing Expected PCR Value

```
entry hash   = SHA256(ContainerID || ImageDigest || ConfigDigest || EventType)
expected PCR = 32 zero bytes, then for each entry: SHA256(expected PCR || entry hash)
```

An empty digest adds nothing to the entry hash. `ComputeEntryHash` computes the
first line and `ComputeExpectedPCRFromLog` the second. `Timestamp`,
`ContainerName`, `Image` and `Description` are not covered by the hash.

### Verification

`ContainerAttestor` (`pkg/compute/container/attestation.go`) has two entry points:

| Method | What it checks |
|---|---|
| `Attest(ctx, containerID, log)` | Finds the container's create entry, replays the log, takes a quote over a fresh nonce and compares the workload PCR with the replayed value. |
| `VerifyAttestation` | The same, and the quote's signature against the host's attestation key. |

| Option | Default |
|---|---|
| `WithPCRIndex` | 14 (`DefaultPCRIndex`) |
| `WithMeasurementBank` | `sha256` |
| `WithThreadSafeMeasurementLog` | A new empty log |
| `WithAttestingRuntime` | None: `Attest` returns `AttestationRuntimeUnavailableError` |
| `WithQuoteVerifier` | The host TPM, when it can verify quotes (`HostTPMProvider` can). Otherwise none: `VerifyAttestation` returns `QuoteVerifierUnavailableError` |

| Error | Meaning |
|---|---|
| `ErrMeasurementLogInvalid` | The log or an entry is not usable |
| `ErrContainerNotFound` | The log has no create entry for the container |
| `ErrQuoteVerificationFailed` | The quote's signature did not verify |
| `UnmeasuredLaunchError` | A launch was refused because it could not be measured; it carries the container, the stage and the cause |
| `MeasuredRuntimeUnavailableError` | A launch was refused because the host has a TPM but neither docker nor podman to measure it with |
| `MeasurementDigestError` | An entry's image or configuration digest is not valid |

How the host itself is checked before a container is accepted is in
[architecture.md](architecture.md), "Container attestation".

### One Derivation: What Is Launched Is What Is Measured

The container's effective launch configuration — every mount, every device,
every flag — is derived **exactly once**, by `newLaunchConfig` in
`pkg/compute/container/launch_config.go`, into a `*PodmanContainerConfig`.
That single value is what the container backend is handed, and it is the only
input to the measurement: `PodmanContainerConfig.AttestationSpec` projects it
onto the go-quicbaas SDK container spec that
`orchestration.ContainerConfigDigest` hashes. `Orchestrator.measureCreate`
takes the launch configuration and is given no access to the
`OrchestratorContainerSpec`, so the measurement path cannot reach a field the
launch path did not derive.

`OrchestratorContainerSpec.ToAttestationSpec` is a convenience over that same
path (`newLaunchConfig(spec).AttestationSpec()`), not a second derivation.

Two consequences of measuring the launch configuration are worth stating:

- `Command` and `Args` are concatenated into the single argv the container
  executes, so two specifications that differ only in where the command stops
  and the arguments begin measure identically. They launch the same process.
- Exposing the host TPM has exactly one representation, a mount of
  `/dev/tpm0`, which is part of the measured mount list. There is no parallel
  TPM boolean on the launch configuration: the backend recognizes the grant
  from the mount itself (`PodmanContainerConfig.GrantsTPMDevice`), so the
  device cannot be requested without appearing in the digest.

The remaining risk is omission rather than divergence — a field added to the
launch configuration and used by the backend, but dropped by
`AttestationSpec`. `TestLaunchConfig_MeasurementCoverage` enumerates every
field of the launch configuration by reflection and fails until the new field
is classified as measured or as a stated gap;
`TestOrchestratorContainerSpec_MeasurementGaps` does the same for the
specification. Neither can be satisfied by omission.

### Container Configuration Included in Measurement

`ConfigDigest` is `orchestration.ContainerConfigDigest` over the measurement
spec produced by `PodmanContainerConfig.AttestationSpec`. It covers exactly
these fields and nothing else:

| Field | SDK spec field | Notes |
|-------|----------------|-------|
| Image reference | `Image` | Pinned form, i.e. `repository@sha256:...` when a digest is known |
| Image content digest | `ImageDigest` | Resolved, never a hash of the reference |
| Environment variables | `Env` | Hashed in sorted key order |
| Labels | `Labels` | Hashed in sorted key order |
| Mount source, target, read-only, **type** | `Mounts[i]` | Declaration order is significant |
| **Host TPM device** | `Mounts[i]` | `TPMAccess` is the `/dev/tpm0` entry in the measured mount list |
| Port mappings | `Ports` | Canonical `[hostIP:]hostPort:containerPort[/proto]` |
| Working directory | `WorkDir` | |
| Entrypoint, argv | `Entrypoint`, `Command` | Order significant; `Command` is the spec's command followed by its args |
| Network mode | `Network` | The declared platform mode, including `sdn` — see the gap list below |
| User/Group | `User` | |
| **Privileged mode** | `Privileged` | |
| **Added capabilities** | `CapAdd` | Sorted before hashing: order is not significant |
| **Dropped capabilities** | `CapDrop` | Sorted before hashing: order is not significant |
| Auto-remove | `AutoRemove` | |

The container **name** is deliberately excluded: it is a per-instance
identifier, so two identically configured containers with different names
measure identically.

The bold rows are the ones that decide how much of the host a workload can
reach. Nothing may be folded into a label to get it measured: an unmeasured
field is measured by adding it to the SDK container spec and its digest.

A change to any measured field changes `ConfigDigest`. A golden value recorded
before the change must be recorded again from a new launch. There is one
measurement format, with no version field.

#### Measurement gaps

Two kinds of field are outside `ConfigDigest`, and the distinction matters.

**Upstream gaps.** The field changes what the container can reach, but the SDK
container spec has no field for it. Each names the upstream field that would
close it. Closing one means adding that field to
`go-quicbaas/pkg/orchestration` and its `ContainerConfigDigest`, and then
recording golden values again.

| Field | Why it matters | Closed by |
|-------|----------------|-----------|
| `MountConfig.Propagation` | `rshared` propagation can leak mount events back to the host; a shared mount can be substituted for a private one. Inert today: the launch configuration does not carry it | `orchestration.ContainerMount.Propagation` |
| `Network.Hostname` | Reaches the container as the OCI process hostname | `orchestration.ContainerSpec.Hostname` |
| `Network.DNSServers` | Changes name resolution, and therefore reachability. Also dropped at the podman adapter today, so it currently reaches nothing | `orchestration.ContainerSpec.DNS` |
| `Network.DNSSearch` | Same as DNS servers | `orchestration.ContainerSpec.DNSSearch` |
| `Network.ExtraHosts` | Would override `/etc/hosts` entries. Inert today: no launch path applies it | `orchestration.ContainerSpec.ExtraHosts` |
| Read-only rootfs | Whether the container can write its own filesystem. Inert today: nothing sets it | `orchestration.ContainerSpec.ReadOnlyRootFS` |
| `Network.SDN` | Bridge, VLAN, static IP, security groups and OpenFlow rules decide reachability. A network manager applies it when the container starts, outside the configuration the backend receives, so it is not part of the container-config digest at all. Inert today: `platformd` sets no network manager on the orchestrator | An SDN attachment digest folded into the measurement |

**Deliberate exclusions.** These are availability, lifecycle or management
concerns rather than integrity, or nothing in the launch path reads them.
Measuring them would make golden values brittle without protecting anything.

| Field | Why it is not measured |
|-------|-----------------------|
| `Resources` | CPU, memory and process limits can starve a workload but cannot change what it runs or what it can reach. They are carried on the effective launch configuration and the podman backend applies them. This is a decision, not a missing field |
| `RestartPolicy` | Lifecycle, not integrity, and inert: nothing in the launch path reads the field |
| `HealthCheck` | Inert: no code path applies it, so the command cannot reach a container. If it were applied it would have to be measured, because the runtime would execute it inside the container |
| `Annotations` | Inert metadata with no consumer. `Labels` are measured and are where measured metadata belongs |
| `Service` | Selects who supervises the container, not its contents or privileges. Only embedded supervision is accepted; see below |
| Stop timeout | Bounds how long a stop waits: availability only |

`TestOrchestratorContainerSpec_MeasurementGaps` and
`TestLaunchConfig_MeasurementCoverage` in `pkg/compute/container` pin both
lists exhaustively: a field that starts affecting the digest, and a field newly
added to either the specification or the launch configuration, both fail the
tests and force this table, the `AttestationSpec` doc comment and the
classification to be updated together.

#### Standalone service mode is refused

`platformd` starts and supervises every container it measures. It generates no
systemd unit and no rc script, so there is no second launch path that could run
a configuration other than the measured one.

`ServiceConfig.Validate` returns `ErrStandaloneModeUnsupported` when the mode is
`standalone`, and when a `standalone` block is present under any mode. An empty
mode means `embedded`.

## Workload Chain Library

Package `pkg/attestation/workload`. It keeps an ordered list of workload starts
and extends each into a PCR.

### Measurement formula

```
digest  = HASH(workload_type || "|" || workload_id || "|" || image_digest)
new PCR = HASH(current PCR || digest)
```

`HASH` is the algorithm of the configured bank.

### Types

| Type | Fields |
|---|---|
| `WorkloadType` | `container`, `vm` |
| `WorkloadMeasurement` | `WorkloadType`, `WorkloadID`, `ImageDigest`. `Validate` requires a known type and an ID. |
| `ChainEntry` | `Timestamp`, `WorkloadType`, `WorkloadID`, `ImageDigest`, `Digest`, `PCRValue` (after this entry) |
| `ChainStatistics` | `TotalEntries`, `VMCount`, `ContainerCount`, `FirstEntryTime`, `LastEntryTime`, `CurrentPCRValue` |

### ChainManager

`NewChainManager(opts...)` with `WithTPMDevice` and `WithLogger`.

| Method | Effect |
|---|---|
| `Initialize(ctx, cfg)` | Must be called once before any other method |
| `ExtendPCR(ctx, measurement)` | Extends the PCR and appends an entry |
| `GetChainHistory()` | Returns a copy of the entries |
| `VerifyChain(ctx, expectedPCRValue)` | Replays the entries from zero and compares |
| `GetCurrentPCRValue(ctx)` | The PCR value; computed from the entries when there is no TPM device |
| `GetStatistics()` | Counts and times |
| `Reset(ctx)` | Clears the entries. It does not change the PCR. |
| `Close()` | Releases the chain |

`SoftwareTPM` satisfies the TPM interface for tests. It is not a root of trust.

### LifecycleManager

`NewLifecycleManager(chain, cfg, opts...)` with `WithLifecycleLogger`. It
implements `LifecycleHook`: `OnWorkloadStart` records the workload and, when
`Enabled` is true, measures it into the chain, and
`OnWorkloadStop` records an event without changing the PCR. `GetActiveWorkloads`,
`GetEventHistory`, `IsWorkloadActive`, `GetEventCount` and
`GetActiveWorkloadCount` read its state.

### WorkloadConfig

| Field | YAML key under `attestation.workload` | Default |
|---|---|---|
| `Enabled` | `enabled` | `false` |
| `PCR` | `pcr` | 14 |
| `PCRBank` | `pcr-bank` | `sha256` |
| `IncludeImageDigest`, `IncludeContainerID`, `IncludeWorkloadType` | `include-image-digest`, `include-container-id`, `include-workload-type` | No effect: the digest always covers all three values |

These keys configure the library only. `platformd` reads them from its
configuration file and nothing acts on them; they do not change the PCR the
container attestor uses.

Banks are `sha256`, `sha384` and `sha512`, and `sha1` except in a FIPS build.

### Errors

| Error | Returned when |
|---|---|
| `ErrChainNotInitialized`, `ErrChainAlreadyInitialized` | `Initialize` was not called, or was called twice |
| `ErrInvalidWorkloadType`, `ErrInvalidWorkloadID` | The measurement is not valid |
| `ErrInvalidConfig`, `ErrInvalidHashAlgorithm` | The configuration or the bank is not valid |
| `ErrPCRExtensionFailed`, `ErrPCRReadFailed`, `ErrTPMNotAvailable` | The TPM operation failed |
| `ErrChainVerificationFailed` | The replay does not match the expected value |
| `ErrLifecycleNotInitialized` | The lifecycle manager is closed. A nil chain or configuration is `ErrInvalidConfig` |
| `ErrContextCanceled` | The context ended |

## Related Documentation

- [Architecture](architecture.md)
- [Engineering contract](engineering.md)
- [API](api.md)
- [Container orchestrator](../compute/container-orchestrator.md)
