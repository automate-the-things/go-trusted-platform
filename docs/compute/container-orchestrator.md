# Container Orchestrator

> **Status: REFERENCE** · Last verified: 2026-12-27
> Deep dive on `pkg/compute/container`: the attested container engine, OPA policy, SDN networking and service modes.

Container lifecycle management with TPM-based attestation and policy enforcement.

## Overview

`platformd` runs containers with:

- embedded Podman container management;
- event-log based attestation on a host with a TPM (PCR 14 aggregate plus a
  measurement log);
- REST, gRPC, QUIC, MCP and Unix socket APIs.

The package also holds parts that `platformd` does not install. A program that
builds the engine itself passes them as options:

| Part | Option | Without it |
|---|---|---|
| OPA policy (built-in and custom modules) | `WithLifecyclePolicyEvaluator`, with `OrchestratorConfig.EnablePolicy` for the check in `Create` | `EvaluatePolicy` allows every spec, and `Create` checks no policy |
| Image pull and signature verification | `WithImageManager` | `VerifyImage` returns `ErrImageManagerUnavailable`; `PullImage` pulls through podman |
| SDN container networking (OVS ports, VLANs, OpenFlow rules) | `WithLifecycleNetworkManager` | the container gets no OVS port |

The policy and network options take the interfaces `LifecyclePolicyEvaluator`
and `LifecycleNetworkManager`. `ContainerPolicyEvaluator` and
`SDNNetworkManager` have other method names and do not satisfy them, so the
program that builds the engine also writes a small adapter for each.

## Architecture

```mermaid
graph TB
    subgraph "platformd"
        CO[Container Orchestrator]
        PM[Podman Manager]
        ML[Measurement Log]
    end

    subgraph "Attestation"
        PCR14[PCR 14]
        TPM[TPM 2.0]
    end

    subgraph "Library options"
        OPA[OPA policy evaluator]
        IMG[Image manager]
        NET[SDN network manager]
    end

    CO --> PM
    CO --> ML
    ML --> PCR14
    PCR14 --> TPM
    CO -.-> OPA
    CO -.-> IMG
    CO -.-> NET
```

## Production Wiring: Consolidated Compute Orchestrator

The container `Orchestrator` engine (attestation, policy, image verification,
logs) is the only container orchestrator in the daemon. The daemon reaches it
through `container.ComputeOrchestrator`
(`pkg/compute/container/compute_orchestrator.go`), which presents the
platform-wide `compute.Orchestrator` interface (device-profile lifecycle,
OVS network attach/detach, 802.1X port authentication) on top of the engine
and forwards the capability verbs (`Exec`, `Metrics`, `Attach`, `Logs`, `Attest`, `VerifyAttestation`,
`EvaluatePolicy`, `PullImage`, `VerifyImage`) so API layers can reach them via
capability type assertions.

Key wiring facts:

- `platformd serve` constructs the orchestrator in both the webservices and
  daemon-only paths (`pkg/daemon/commands/serve.go`,
  `newComputeOrchestrator`). `compute.provider` selects the backend; empty
  means `local-container`, which is this orchestrator.
- When the host TPM is available, the registered factory (`register.go`)
  calls `container.NewHostTPMProvider` with it. The provider (backed by the go-xkms SDK `TrustedPlatformModule`) fills the go-quicbaas
  `orchestration.HostTPM` seam and enables workload measurement into PCR 14
  plus IAK-signed quote attestation. The orchestrator additionally builds
  the SDK trust stack (`container.NewTrustStack`), which supplies image
  digest resolution and the Tier 1 attesting runtime
  (`container.NewAttestingRuntime` layers that attesting runtime over a
  Tier 0 runtime the caller already holds). Without a TPM the
  orchestrator runs unmeasured and `Attest` returns a typed error. A host
  with a TPM never starts a workload unmeasured. When it has neither `docker`
  nor `podman` on `PATH` (the SDK's `ContainerRuntimeNotAvailableError`), the
  orchestrator still starts, so the compute API stays served, but every
  container create and start is refused with
  `MeasuredRuntimeUnavailableError`, which names the missing runtimes. The
  refusal answers before the instance lookup, so a start of an instance the
  host never created is refused too, not reported as not found.
  Every other trust-stack failure stops the orchestrator from starting.
- `container.NewSDKContainerAttestor` builds the SDK's runtime attestor over
  the platform's host TPM. `container.NewFleetContainerAttestor` wraps it with
  the fleet policy: device registry lookup, the profile's golden PCRs, and
  quarantine plus re-attestation on drift. The embedded QuicBaaS server
  registers `pkg/storage/quicbaas.ContainerAttestorAdapter` through
  `WithContainerAttestor` when it starts. `wireAttestationOnConfig` then
  installs the fleet attestor into that adapter
  (`pkg/daemon/commands/attestation_init.go`).

  The attestor is installed only when this node has:
  - the embedded QuicBaaS server;
  - its own device record (`attestation.reporting.enabled`);
  - a host TPM;
  - a container runtime binary.

  Without them, `Security().Attestation().AttestContainer` returns
  `ErrContainerAttestorNotAvailable`. The fail-closed rules are listed in
  [`engineering.md`](engineering.md) §5, invariant 9.
- TPM passthrough: when `PodmanConfig.EnableTPMAccess` is set, container
  specs carry `TPMAccess: true` and the engine mounts `/dev/tpm0` into the
  container. The mount is the only representation of the grant, so it is part
  of the measured configuration. The knob is a default for the **specification**
  and is applied by `buildContainerSpec` before measurement; the runtime and
  manager carry no TPM default of their own, so there is no way to hand a
  container the host TPM outside its measured configuration.
- `platformd` creates a container from a device profile. `buildContainerSpec`
  sets only the name, the image, the environment, the labels and `TPMAccess`;
  the other fields of `OrchestratorContainerSpec` are for programs that use the
  engine as a library.
- platformd generates no systemd unit or OpenRC script. Containers run through
  the podman manager inside the daemon.
- The OVS client exists only when the OVS socket is detected (same gating as
  the SDN service). `AttachNetwork` needs it; port authentication additionally
  requires `PortAuthEnabled` plus a policy engine, which `platformd` does not
  set.

Live container RPCs per protocol:

| Operation | gRPC | REST | QUIC | MCP |
|-----------|------|------|------|-----|
| Create/Start/Stop/Delete/Get/List | ComputeService RPCs | `/api/v1/compute/containers*` | direct + category sub-opcodes | `container_*` tools |
| Attest (incl. attest-on-create) | `AttestContainer` | `POST .../{id}/attest` | `OpContainerAttest` (0xEC) sub-opcode under compute extended category 0x69 | `container_attest` |
| Exec | `ExecContainer` | `POST .../{id}/exec` | sub-opcode under category 0x69 | `container_exec` |
| Metrics | `GetContainerMetrics` | `GET .../{id}/metrics` | sub-opcode under category 0x69 | `container_metrics` |
| Logs, a page | `ReadContainerLogs` | `GET .../{id}/logs` | `OpContainerLogs` (0xAF direct, also via category) | `container_logs` |
| Logs, followed | `GetContainerLogs` (server streaming) | — | — | — |

QUIC note: the direct container opcodes 0xEC and 0xFC-0xFF are shadowed by
the PXE ranges in the top-level dispatcher, so remote clients send them as
sub-opcodes in `payload[0]` under the compute extended category opcode
(`OpVMExtendedCategory`, 0x69) — the same framing the extended VM
operations use.

## Key Interfaces

### ContainerOrchestrator Interface

```go
// ContainerOrchestrator manages container lifecycle with attestation
type ContainerOrchestrator interface {
    // Lifecycle
    Create(ctx context.Context, spec *OrchestratorContainerSpec) (*Container, error)
    Start(ctx context.Context, id string) error
    Stop(ctx context.Context, id string, timeout time.Duration) error
    Remove(ctx context.Context, id string, force bool) error

    // Status
    Get(ctx context.Context, id string) (*Container, error)
    List(ctx context.Context, opts ListOptions) ([]*Container, error)
    Logs(ctx context.Context, id string, opts LogOptions) (io.ReadCloser, error)

    // Attestation
    Attest(ctx context.Context, id string) (*AttestationReport, error)
    VerifyAttestation(ctx context.Context, id string, evidence []byte) error

    // Policy
    EvaluatePolicy(ctx context.Context, spec *OrchestratorContainerSpec) (*PolicyDecision, error)

    // Image
    PullImage(ctx context.Context, ref string, opts PullOptions) error
    VerifyImage(ctx context.Context, ref string) (*ImageVerification, error)

    Close() error
}
```

### OrchestratorContainerSpec

Defined in `pkg/compute/container/config.go`:

```go
type OrchestratorContainerSpec struct {
    Name          string
    Image         string
    Command       []string
    Args          []string
    Env           map[string]string
    Mounts        []MountConfig
    Resources     ResourceConfig
    Network       ContainerNetworkConfig
    Service       ServiceConfig
    Labels        map[string]string
    Annotations   map[string]string
    User          string
    WorkingDir    string
    Privileged    bool
    Capabilities  CapabilityConfig
    RestartPolicy RestartPolicy
    HealthCheck   *HealthCheckConfig
    Ports         []PortMapping
    TPMAccess     bool
}

type ResourceConfig struct {
    CPULimit          string  // e.g., "2" or "0.5"
    CPUShares         int64
    MemoryLimit       string  // e.g., "2G"
    MemorySwap        string
    MemoryReservation string
    PidsLimit         int64
}

type ServiceConfig struct {
    Mode       ContainerServiceMode  // embedded; standalone is refused
    Standalone *StandaloneConfig
}
```

The engine does not pass `Annotations`, `RestartPolicy`, `HealthCheck`, a
mount's `Propagation` or the network's `ExtraHosts` to the runtime. Setting them
has no effect on the container.

`ContainerNetworkConfig` and `SDNConfig` are under
[Network Configuration](#network-configuration).

## Lifecycle Management

### Container States

```
┌─────────────────┐
│     Created     │  Container exists, not running
└────────┬────────┘
         │ Start()
┌────────▼────────┐
│     Running     │  Container executing
└────────┬────────┘
         │ Stop()
┌────────▼────────┐
│     Stopped     │  Container exited
└────────┬────────┘
         │ Remove()
┌────────▼────────┐
│    Removing     │  Container being deleted
└─────────────────┘
```

`ContainerState` (`pkg/compute/container/orchestrator.go`) also has `paused`,
`restarting`, `exited` and `dead`. A removed container has no state: it is
gone.

### Lifecycle Flow

This example uses the engine as a library, with an SDN network manager
installed:

```go
// Create container
spec := &OrchestratorContainerSpec{
    Name:  "web-api",
    Image: "registry.example.com/api:v1.2",
    Network: ContainerNetworkConfig{
        Mode: NetworkModeSDN,
        SDN: &SDNConfig{
            Bridge:         "br-platform",
            VLANID:         100,
            SecurityGroups: []string{"web-frontend"},
        },
    },
}

container, err := orchestrator.Create(ctx, spec)
if err != nil {
    return err
}

// Start container
err = orchestrator.Start(ctx, container.ID)

// Stop container (10s timeout)
err = orchestrator.Stop(ctx, container.ID, 10*time.Second)

// Remove container
err = orchestrator.Remove(ctx, container.ID, false)
```

## TPM Attestation with Measurement Log

### Event-Log Approach

PCR 14 can only be extended while the host is up. One register therefore serves
all containers, with an event log beside it:

- **PCR 14** holds the aggregate hash of all container measurements
- A **Measurement Log** records each container event
- Verification replays the log to reconstruct expected PCR value

```mermaid
sequenceDiagram
    participant Client
    participant Orchestrator
    participant MeasurementLog
    participant TPM
    participant Verifier

    Client->>Orchestrator: Create Container
    Orchestrator->>Orchestrator: Resolve image digest
    Orchestrator->>Orchestrator: Compute configuration digest
    Orchestrator->>TPM: Extend PCR 14
    Orchestrator->>MeasurementLog: Append entry

    Note over MeasurementLog: Log tracks individual container measurements

    Client->>Orchestrator: Request Attestation
    Orchestrator->>TPM: Generate Quote (PCR 14)
    Orchestrator->>Client: Quote + Measurement Log

    Client->>Verifier: Verify Attestation
    Verifier->>Verifier: Replay log to compute expected PCR
    Verifier->>Verifier: Compare with quoted PCR
    Verifier->>Client: Attestation Result
```

### Measurement Log Structure

```go
type MeasurementLog struct {
    Entries []MeasurementEntry
}

type MeasurementEntry struct {
    ContainerID    string
    ContainerName  string
    Timestamp      time.Time
    EventType      MeasurementEventType
    Image          string  // Image reference the container was created from
    ImageDigest    string  // Canonical OCI content digest, "sha256:<64 hex>"
    ConfigDigest   string  // orchestration.ContainerConfigDigest, same form
    CumulativeHash []byte  // Hash extended to PCR 14
    Description    string
}

// Measurement event types (also EventContainerExec, EventConfigChange)
const (
    EventContainerCreate MeasurementEventType = "container_create"
    EventContainerStart  MeasurementEventType = "container_start"
    EventContainerStop   MeasurementEventType = "container_stop"
    EventContainerRemove MeasurementEventType = "container_remove"
)
```

### Layer split

Everything below Tier 3 comes from the go-quicbaas SDK; the platform
implements none of it:

| Operation | Owner |
|-----------|-------|
| Image content digest resolution | `orchestration.ExecContainerRuntime.ResolveImageDigest` + `ValidateImageDigest` |
| Deterministic configuration digest | `orchestration.ContainerConfigDigest` |
| PCR extend / read / quote | `orchestration.HostTPM` (filled by `container.HostTPMProvider`) |
| Fresh quote + golden-PCR comparison | `orchestration.AttestingContainerRuntime.Attest` |
| Measurement event log + replay | platform (`measurement_log.go`) |
| Quote IAK signature verification | platform (`container.QuoteVerifier`) |
| Device registry lookup, golden PCRs from the device profile, quarantine and re-attestation on drift | platform (`container.FleetContainerAttestor`) |

### Attestation Flow

1. **Container Create (fail closed):**
   - Resolve the image's OCI content digest through the SDK runtime. A
     locally built image with no repository digest is an ERROR; the
     reference is never hashed as a substitute.
   - Compute the configuration digest with
     `orchestration.ContainerConfigDigest`.
   - Compute entryHash = SHA256(containerID || imageDigest || configDigest || eventType)
   - Extend PCR 14 with entryHash.
   - Append the entry to the measurement log.
   - Any failure returns `UnmeasuredLaunchError` and the created container
     is removed. A container is measured or it does not run.

2. **Container Start:**
   - The start event is measured BEFORE the container is handed to the
     runtime; a failed measurement aborts the launch.

3. **Container Stop/Remove:**
   - Post-hoc records: a failure is logged, and the log replay fails closed
     at the next verification.

4. **Attest** (a request for one container):
   - The platform replays the measurement log to derive the golden PCR 14
     value.
   - The SDK attesting runtime takes a fresh nonce-bound quote and compares
     the quoted PCR set against that golden value, returning
     `orchestration.PCRMismatchError` on drift.
   - The platform then verifies the quote's IAK signature, binding the
     evidence to this device. `HostTPMProvider.VerifyQuote` checks it under
     the scheme the IAK's key attributes declare (`vm.QuoteSignatureAlgorithm`,
     then `vm.VerifyQuoteSignatureWithAlgorithm`). An IAK that names no scheme
     fails with `ErrQuoteSchemeUnavailable`; no scheme is inferred from the key
     type.

### Configuration digest coverage

The launched configuration and the measured configuration are **one value**.
`newLaunchConfig` derives a container's effective launch configuration —
mounts, devices and flags — exactly once, the backend is handed that value, and
`PodmanContainerConfig.AttestationSpec` projects the same value onto the SDK
`orchestration.ContainerSpec` that `ContainerConfigDigest` hashes.
`measureCreate` receives the launch configuration and no specification, so it
cannot measure anything other than what the container is about to receive.
`OrchestratorContainerSpec.ToAttestationSpec` is a convenience over that path,
not a second derivation.

`TPMAccess` is a `/dev/tpm0` bind mount in the measured mount list, with no
boolean beside it: the backend recognizes the grant from the mount
(`GrantsTPMDevice`). `TestLaunchConfig_MeasurementCoverage` checks that a change
to a launch setting changes the digest, or that the setting is a listed gap.

The privilege dimension — `Privileged`, `Capabilities.Add`,
`Capabilities.Drop` and each mount's `Type` — maps to SDK fields
(`Privileged`, `CapAdd`, `CapDrop`, `ContainerMount.Type`) and is measured
directly. Capability lists are sorted before hashing, so their declaration
order does not change the digest.

Nothing is folded into a label to get it measured. A field the SDK digest does
not cover is a stated gap.

The full measured field list, the upstream gaps and the deliberate exclusions
are documented in
[Workload Attestation](../attestation/workload-attestation.md#container-configuration-included-in-measurement).

### Image verification

`VerifyImage` reports the image's resolved OCI content digest alongside the
signature verdict. The digest comes from `GetImageDigest`, so it is the image's
own content digest and never a hash of the image reference. An image whose
digest cannot be resolved produces NO result: the call returns an error and the
signature verifier is not even consulted, because a verdict that cannot name
its artifact is not evidence. An orchestrator with no `ImageManager` returns
`ErrImageManagerUnavailable` rather than a synthesized "unverified" result.

### Verification

```go
// Excerpt: the nil checks and most result fields are left out.
func (a *ContainerAttestor) VerifyAttestation(ctx context.Context,
    containerID string, log *ThreadSafeMeasurementLog) (*AttestationVerificationResult, error) {

    // Tier 3: replay the event log into the golden PCR 14 value and recover
    // the image identity recorded at container creation.
    // Tier 1 (SDK): take a fresh quote and compare it against that value.
    evidence, err := a.Attest(ctx, containerID, log)
    if err != nil {
        result.Error = err.Error()
        return result, err // orchestration.PCRMismatchError on drift
    }

    // Tier 3: bind the quote to this device's IAK.
    if err := a.verifier.VerifyQuote(ctx, evidence.Quoted, evidence.Signature); err != nil {
        return result, ErrQuoteVerificationFailed
    }

    result.Verified = true
    return result, nil
}
```

## OPA Policy Enforcement

A library option (`WithLifecyclePolicyEvaluator`); `platformd` does not install
an evaluator. `NewContainerPolicyEvaluator(config, engine)` needs an initialized
engine from `pkg/policy/opa`, which only a binary built with the `opa` tag has.
Without one it returns `ErrPolicyEngineNotInitialized`.

### Policy Sources

| Source | Loaded as | Description |
|--------|-----------|-------------|
| Built-in | `container_image_signature`, `container_privileged`, `container_resource_limits` | `pkg/policy/opa/policies/container_*.rego`, part of the shared engine |
| Custom directory | `container_custom_<name>` | `.rego` files from `CustomPolicyDir` |
| Remote bundle | `container_bundle_<name>` | one Rego module fetched from `PolicyBundleURL` with HTTP GET, at most 10 MB |

### Policy Configuration

```go
type PolicyConfig struct {
    EnableBuiltinPolicies bool
    CustomPolicyDir       string
    PolicyBundleURL       string
    DecisionMode          PolicyDecisionMode
}

type PolicyDecisionMode string
const (
    PolicyModeEnforce  PolicyDecisionMode = "enforce"   // Block on deny (default)
    PolicyModeAudit    PolicyDecisionMode = "audit"     // Log but allow
    PolicyModeDisabled PolicyDecisionMode = "disabled"  // Skip evaluation
)
```

### Writing a Policy

The engine reads two rules from each module: `allow` and `violations`. A
violation whose `rule` is `warn` is a warning. Any other violation, or `allow`
false, denies. Modules use Rego v1 syntax:

```rego
package container.custom.registry

import rego.v1

default allow := false

allow if count(deny) == 0

violations contains {"rule": "deny", "message": msg, "severity": "error"} if {
    some msg in deny
}

# Restrict to specific registries
deny contains msg if {
    allowed := {"registry.example.com", "docker.io"}
    not allowed[input.image.registry]
    msg := sprintf("image registry %s is not in the allowed list", [input.image.registry])
}

# Limit memory (memory_limit is in bytes)
deny contains msg if {
    input.container.resources.memory_limit > 8589934592
    msg := "container memory limit exceeds 8 GB"
}
```

A module that does not compile is refused, and the modules loaded before stay
in force.

### Policy Input Schema

The document Rego sees as `input` (`pkg/compute/container/policy.go`):

```go
type OPAPolicyInput struct {
    Container     ContainerPolicySpec  // input.container
    Image         OPAImageInfo         // input.image
    Network       NetworkPolicyInfo    // input.network
    DeviceProfile *DeviceProfileInfo   // input.device_profile
    User          *UserContext         // input.user, for RBAC policies
    Namespace     string
}

type OPAImageInfo struct {
    Registry   string
    Repository string
    Tag        string
    Digest     string
    Labels     map[string]string
    Signature  *OPASignatureInfo
}
```

### Policy Evaluation Flow

1. `Create` validates the specification and checks that the name is free.
2. With `EnablePolicy` set and an evaluator installed, `Create` calls
   `LifecyclePolicyEvaluator.EvaluateContainerSpec`. The adapter builds the
   `OPAPolicyInput` from the specification and calls
   `ContainerPolicyEvaluator.Evaluate`.
3. `Evaluate` runs the built-in modules (when enabled) and the modules that
   `LoadPolicies` loaded. In `disabled` mode it allows without running any.
4. `ShouldBlock` tells the adapter whether a denial blocks: yes in `enforce`
   mode, no in `audit` mode. The adapter logs an audited denial; the evaluator
   does not.
5. When the adapter answers "not allowed", `Create` fails with
   `ErrPolicyDenied`.

## SDN/OpenFlow Network Integration

A library option (`WithLifecycleNetworkManager`); `platformd` does not install a
network manager. The engine sets the network up when a container with network
mode `sdn` starts, and tears it down on stop and remove.

### Network Configuration

```go
type ContainerNetworkConfig struct {
    Mode       NetworkMode  // bridge, host, none, sdn
    SDN        *SDNConfig   // used only when Mode is sdn
    DNSServers []string
    DNSSearch  []string
    Hostname   string
    ExtraHosts []string     // hostname:ip
}

type SDNConfig struct {
    Bridge         string   // OVS bridge name
    VLANID         uint16   // VLAN assignment
    OVSPort        string   // OVS port name (auto-generated if empty)
    FlowTable      int
    FlowPriority   int
    SecurityGroups []string
    OpenFlowRules  []OpenFlowRule
    IPAddress      string
    MACAddress     string
}
```

### Container Network Example

Network settings belong to each container specification; the device profile
has no container or network block. The YAML keys are those of
`OrchestratorContainerSpec`:

```yaml
name: "web-api"
image: "registry.example.com/api:v1.2"
network:
  mode: sdn
  sdn:
    bridge: "br-platform"
    vlan_id: 100
    security_groups: ["web-frontend"]
```

Security groups are registered by name with the `SecurityGroupManager`
(`DefaultSecurityGroupManager.RegisterSecurityGroup`) and turned into flows by
`SecurityGroupToFlows`.

### Network Setup Flow

`SDNNetworkManager.SetupContainerNetwork`, for mode `sdn`:

1. Name the port: `OVSPort`, or a name generated from the container ID with the
   configured prefix (`ctr-` by default).
2. Add the port to the bridge: `Bridge`, or the manager's `OVSBridge`.
3. Set the VLAN tag: `VLANID`, or the manager's `DefaultVLAN`. A failure removes
   the port again.
4. Install the `OpenFlowRules`, then the flows of each security group.
   `GetContainerNetworkInfo` reports the number installed in `FlowCount`.

`IPAddress` and `MACAddress` are recorded in the network information. This
setup does not configure them on the port.

## Service Modes

A container runs in `embedded` mode: `platformd` manages it directly.
`standalone` is refused by validation with `ErrStandaloneModeUnsupported`, as is
a `Standalone` block under any mode: nothing would honour its restart policy or
limits.

### Service Mode Configuration

```go
type ContainerServiceMode string

const (
    ServiceModeEmbedded   ContainerServiceMode = "embedded"
    ServiceModeStandalone ContainerServiceMode = "standalone"
)

type ServiceConfig struct {
    Mode       ContainerServiceMode
    Standalone *StandaloneConfig
}

type StandaloneConfig struct {
    ServicePath        string    // Custom service file path
    Restart            string    // always, on-failure, no
    After              []string  // Service dependencies
    Wants              []string  // Service wants
    CPUQuota           string    // e.g., "200%"
    MemoryMax          string    // e.g., "4G"
}
```

platformd generates no systemd unit or OpenRC script for a container.

## Package Structure

```
pkg/compute/container/
├── orchestrator.go         # ContainerOrchestrator interface + types
├── compute_orchestrator.go # Consolidated compute.Orchestrator view (OVS, port auth)
├── compute_orchestrator_ops.go # Capability verbs forwarded to the engine
├── register.go             # Registers the container orchestrator factory
├── tpm_provider.go         # HostTPMProvider (xkms TPM -> SDK orchestration.HostTPM)
├── sdk_trust.go            # SDK trust stack + service.ContainerAttestor seam fill
├── fleet_attestor.go       # Fleet policy around the seam (registry, golden PCRs, drift quarantine)
├── sdk_logger.go           # *slog.Logger -> SDK orchestration.Logger adapter
├── podman_adapter.go       # Embedded Podman runtime adapter (PodmanBackend)
├── podman_adapter_ops.go   # Podman adapter operations
├── config.go               # Configuration types and validation
├── launch_config.go        # Effective launch configuration (newLaunchConfig)
├── lifecycle.go            # Rich Orchestrator engine (lifecycle, logs, attest)
├── exec.go                 # Container exec
├── attestation.go          # Event-log attestation (PCR 14 aggregate)
├── measurement_log.go      # Per-container measurement tracking
├── policy.go               # Policy evaluation on the shared pkg/policy/opa engine
├── policy_loader.go        # Custom policy loading (directory, remote)
├── image.go                # Image signing/verification
├── network.go              # SDN/OVS/OpenFlow/VLAN integration
├── errors.go               # Typed error definitions
└── *_test.go               # Unit tests
```

## Error Handling

Excerpt; `pkg/compute/container/errors.go` has the full list.

```go
var (
    ErrContainerNotFound       = errors.New("container not found")
    ErrContainerExists         = errors.New("container already exists")
    ErrContainerRunning        = errors.New("container is running")
    ErrContainerStopped        = errors.New("container is stopped")
    ErrInvalidSpec             = errors.New("invalid container specification")
    ErrPolicyDenied            = errors.New("policy denied operation")
    ErrImageVerificationFailed = errors.New("image verification failed")
    ErrAttestationFailed       = errors.New("attestation failed")
    ErrPCRMismatch             = errors.New("PCR value mismatch")
    ErrQuoteVerificationFailed = errors.New("quote verification failed")
    ErrNetworkSetupFailed      = errors.New("network setup failed")
    ErrImageManagerUnavailable = errors.New("image manager unavailable")
)
```

## See Also

- [Architecture](architecture.md) - Compute orchestrator architecture
- [Embedded Podman Runtime](engineering.md#embedded-podman-runtime) - Direct OCI runtime package documentation
- [Engineering](engineering.md) - Configuration and invariants
- [API](api.md) - API documentation
- [SDN Architecture](../sdn/architecture.md) - SDN/OVS/OpenFlow details
