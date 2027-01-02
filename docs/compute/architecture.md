# Compute Orchestrator Architecture

> **Status: NORMATIVE** · Scope: `pkg/compute/`, `pkg/qemu/`, `pkg/swtpm/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md) ·
> [container-orchestrator.md](container-orchestrator.md) ·
> [cloud-providers.md](cloud-providers.md) · [testing.md](testing.md).

## The problem

A hypervisor answers "can this workload run here". A trusted-computing platform
also has to answer "can this workload be *proved* to be what it claims, and is
it allowed on this network" — and both answers have to be enforceable by
something other than the workload's own assertion.

## The shape chosen

One `Orchestrator` interface over pluggable backends (QEMU/KVM for VMs, podman
for containers, optionally AWS/Azure/GCP), with three platform-specific
additions:

1. **A virtual TPM for VMs.** A `--tpm` VM runs with a software TPM process, so it
   attests with a virtual TPM rather than borrowing the host's.
2. **Port authentication on the VNIC, as a library option.** With
   `PortAuthEnabled` and a `PolicyEngine`, `AttachNetwork` puts a port through
   the same policy engine as a physical device's port. The option is off by
   default, `platformd` does not set it, and no API operation calls
   `AttachNetwork`.
3. **A measured container launch.** On a host with a TPM, a container is
   measured before it runs, and a launch that cannot be measured is refused.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Sharing the host TPM with guests** | Every VM would attest as the host, so per-workload attestation would mean nothing and one compromised guest could exercise the host's root of trust. An attestable VM gets a vTPM. A container spec with `TPMAccess` set does the opposite: it receives the host's `/dev/tpm0`. |
| **Compiling cloud providers in by default** | Three SDK dependency trees in every binary, on a platform whose gateway and worker binaries are attested and whose import closure is guarded. Cloud support is build-tag gated and `ErrComputeProviderNotCompiled` reports its absence as a typed error. |
| **One-shot migration only** | A migration that cannot be staged cannot be confirmed. `PrepareMigration` / `FinalizeMigration` exist alongside `MigrateVM` so the destination can be readied and the cutover verified. |
| **Unary console and log-follow** | An interactive console is not a request/response operation. Console attach and log-follow are gRPC streams with no unary equivalent. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Orchestrator, provider, lifecycle | `pkg/compute/orchestrator.go`, `provider.go`, `lifecycle.go` | this repo |
| Placement (library; nothing calls it) | `pkg/compute/placement.go` | this repo |
| VNIC port authentication | `pkg/compute/port_auth.go` | this repo |
| QEMU/KVM backend | `pkg/compute/qemu*.go`, `pkg/qemu/` | this repo |
| Container backend | `pkg/compute/container/`, `podman/` | this repo |
| Attestation-based network authorization (library; nothing imports it) | `pkg/compute/network/` | this repo |
| Network boot | `pkg/compute/pxe/` | this repo |
| Cloud backends | `pkg/compute/{aws,azure,gcp}/` — **build-tag gated** | this repo |
| **Virtual TPM provisioning** | `pkg/vtpm/`, `pkg/swtpm/` — [`docs/vtpm/`](../vtpm/) | this repo |
| **VM and container attestation** | `pkg/attestation/` — [`docs/attestation/`](../attestation/) | this repo |
| **The datapath a VNIC attaches to** | `pkg/sdn/` — [`docs/sdn/`](../sdn/) | this repo |
| **Container images** | `pkg/registry/` — [`docs/registry/`](../registry/) | this repo |
| **Container trust tiers (pinned/attested/measured)** | consumed through the quicbaas SDK | **not this repo** |
| **Storage, keys, identity** | consumed through the quicbaas SDK | **not this repo** |

Container trust tiers are go-quicbaas's. This repo registers the fleet attestor
(`container.FleetContainerAttestor`) through `WithContainerAttestor`. The fleet
attestor adds the platform's policy around the SDK's runtime attestor:

- it looks the host up in the device registry;
- it applies the golden PCRs of the host's device profile, checked on their
  own before any PCR the request adds;
- on drift it records a cryptographic failure verdict, moves the device to
  quarantine itself (SDN port isolation is added when SDN is wired), and asks
  the attestation collector to re-attest it.

The embedded server registers a lazy adapter
(`pkg/storage/quicbaas.ContainerAttestorAdapter`) when it starts. `platformd`
installs the fleet attestor into that adapter once the attestation services
exist (`pkg/daemon/commands/container_attestor_init.go`). Until then, and on a
node that lacks a prerequisite, `Security().Attestation().AttestContainer`
refuses with a typed error.

## Data flow — creating an attestable VM

`QEMUOrchestrator.CreateWithSpec`, then `Start`:

1. **Check.** A spec the orchestrator cannot honour (`checkVMSpec`) is refused
   with `ErrInvalidVMSpec`, and a full orchestrator (`MaxInstances`) with
   `ErrResourceExhausted`.
2. **GPUs.** Requested GPUs are assigned, and their inventory is measured.
3. **vTPM.** `provisionVTPM` takes the vTPM bundle of the device profile from
   the vTPM service, or has one generated. Without a vTPM service the
   create is refused with `ErrVTPMIdentityRequired` before anything is
   allocated, unless the VM is created with its TPM disabled.
4. **Firmware and disk.** The VM gets UEFI firmware, optionally with Secure
   Boot, its own copy of the vars template, and a qcow2 boot disk. It is now
   `stopped`.
5. **Start.** swtpm starts first, then QEMU, with a NIC on the configured
   bridge. The VM measures its boot into its vTPM.
6. **Attestation.** `AttestVM` returns a quote signed by the vTPM's attestation
   key over the caller's nonce. It is not bound to an attestation of the host.

## Trust boundaries

1. **Guest → host.** A VM is untrusted. Its vTPM is the only channel through
   which it makes a claim the host can check.
2. **Container → host.** `Privileged` in a container spec removes the isolation
   on this boundary; `TPMAccess` puts the **host's** TPM device on the guest
   side of it. Both are deliberate escapes. The create API sets neither.
3. **VNIC → network.** Crossed only after port authentication when
   `PortAuthEnabled` is on. With it off, as in `platformd`, compute adds no
   control on this boundary.
4. **Node → node (migration).** Crossed over mTLS gRPC between daemons. Live
   migration additionally assumes shared storage, which is a shared trust
   domain for the disk. A VM with a vTPM does not cross it.
   `MigrateVM` refuses it with `ErrMigrationDestinationNotAppraised`, because
   `platformd` wires no destination appraiser. With an appraiser that accepts
   the destination it refuses with `ErrMigrationVTPMUnsupported`, because the
   receiver does not restore the vTPM state.
5. **Node → registry.** The node pulls images as a client. The platform's own
   registry can require attestation; see [`docs/registry/`](../registry/).

## What this feature deliberately does not do

- **It does not judge a device.** It provisions the vTPM and produces and checks
  quotes; the attestation feature holds the device verdicts.
- **It does not program the network.** It attaches a VNIC; SDN decides what the
  port may reach.
- **It does not enforce a tenant quota.** The only limit is `MaxInstances` per
  orchestrator.
- **It does not build or store images.** The registry does.
- **It does not offer console or log-follow over REST or MCP** — see the
  rejected alternatives.

## Component Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        pkg/compute                               │
│                                                                  │
│  ┌───────────────────┐  ┌───────────────────┐  ┌──────────────┐  │
│  │  QEMUOrchestrator │  │ LifecycleManager  │  │ port_auth.go │  │
│  │                   │  │                   │  │ (off by      │  │
│  │  instances        │  │  states           │  │  default)    │  │
│  │  ovsClient        │  │  transitions      │  │              │  │
│  │  vtpmGenerator    │  │  validation       │  │              │  │
│  └────────┬──────────┘  └───────────────────┘  └──────┬───────┘  │
│           │                                           │          │
│  ┌────────▼──────────┐                        ┌───────▼───────┐  │
│  │  qemuInstance     │                        │ pkg/sdn/policy│  │
│  │  • QEMU process   │                        │ PolicyEngine  │  │
│  │  • swtpm process  │                        │  SetPortState │  │
│  │  • OVS network    │                        │  ApplyPolicy  │  │
│  └───────────────────┘                        └───────────────┘  │
└──────────────────────────────────────────────────────────────────┘
```

## Core Components

### QEMUOrchestrator

The `Orchestrator` for QEMU/KVM virtual machines. Its main fields:

```go
type QEMUOrchestrator struct {
    config         *OrchestratorConfig
    logger         *logging.Logger
    lifecycle      *LifecycleManager
    ovsClient      *ovs.Client
    mu             sync.RWMutex
    instances      map[string]*qemuInstance
    instanceToPort map[string]string     // filled only with port authentication on
    tpmProvider    *vtpm.TPMProvider
    vtpmGenerator  vtpm.Generator        // nil: a VM with a TPM is refused
    gpuAttestor    GPUAttestor
    launchRegister launchRegisterBackend // GPU inventory measurement
    // ... seams for tests
}
```

It creates and deletes instances, runs their QEMU and swtpm processes, attaches
and detaches networks, and keeps the state of each instance.

### qemuInstance

Internal representation of a VM instance.

```go
type qemuInstance struct {
    vm                *qemu.VM
    instance          *Instance
    ovsNetwork        *qemu.OVSNetwork
    swtpm             tpmEmulator // *swtpm.SWTPM by default
    mu                sync.Mutex
    run               *qemuRun    // cancel func and done channel of the running QEMU
    networkAttached   bool
    primaryPortName   string
    primaryBridgeName string
}
```

### LifecycleManager

Manages instance state transitions with validation.

```go
type LifecycleManager struct {
    mu         sync.RWMutex
    states     map[string]InstanceState
    timestamps map[string]time.Time
}
```

Valid state transitions:
```
unknown    ──▶ creating, error
creating   ──▶ stopped, error
stopped    ──▶ starting, deleting, error
starting   ──▶ running, error
running    ──▶ stopping, suspended, error
suspended  ──▶ running, stopping, error
stopping   ──▶ stopped, error
error      ──▶ deleting
```

An instance in `error` can only be deleted; nothing leaves `deleting`.

## QEMU Integration

### QMP Control Channel

The compute orchestrator uses the QEMU Machine Protocol (QMP) for runtime VM
control: JSON messages over a Unix socket per VM, through the go-qemu library
(`github.com/digitalocean/go-qemu`).

| QMP command | Used for |
|---|---|
| `query-status` | the VM's run state |
| `system_powerdown`, `system_reset` | graceful shutdown, reboot |
| `stop`, `cont` | suspend and resume |
| `savevm`, `loadvm` (through `human-monitor-command`) | internal snapshots |
| `blockdev-add`, `blockdev-del`, `device_add`, `device_del` | disk hot-plug |
| `query-block`, `query-blockstats` | disk information and metrics |
| `object-add`, `migrate-set-parameters`, `migrate-set-capabilities`, `migrate`, `migrate-incoming`, `query-migrate`, `migrate_cancel` | migration |

### VM Lifecycle with QMP

```
                    os/exec                          QMP
  ┌──────────────────────────────────────┬────────────────────────────────┐
  │          Pre-Launch Phase            │       Runtime Phase            │
  │                                      │                                │
  │  1. Build QEMU command line          │  4. Connect to QMP socket      │
  │  2. Start QEMU process (os/exec)     │  5. Query status, control VM   │
  │  3. Wait for QMP socket ready        │  6. Graceful shutdown via QMP  │
  └──────────────────────────────────────┴────────────────────────────────┘
```

`Start` reports success only after step 4: the instance becomes `running`
once its QMP monitor accepts a connection, so suspend, resume and reboot work
as soon as `Start` returns. The monitor is retried for up to 30 seconds while
QEMU initializes. If QEMU exits first, `Start` fails with
`ErrVMExitedDuringStart` and QEMU's own stderr (for example `failed to
initialize kvm: No such file or directory`). If QEMU keeps running but the
monitor never accepts, `Start` kills the process and fails with
`ErrMonitorNotReady`. In both cases the instance is left in `error`.

### VM Configuration

An x86_64 guest runs `qemu-system-x86_64` with:

```
-enable-kvm                                        KVM only (see below)
-machine q35                                       q35,smm=on with Secure Boot
-cpu host                                          max under TCG
-smp cores=<n>,threads=1
-m <memory>
-drive file=<disk>,if=none,format=qcow2,cache=<mode>,id=hd0
-device ahci,id=ahci0
-device ide-hd,drive=hd0,bus=ahci0.0
-boot menu=on,strict=off                           order=n,menu=on,strict=off for pxe
-device VGA
-netdev bridge,id=net0,br=<bridge>                 user mode if the bridge does not exist
-drive if=pflash,unit=0,format=raw,readonly=on,file=<OVMF_CODE>
-drive if=pflash,unit=1,format=<format>,file=<vars copy>
-chardev socket,id=chrtpm,path=<swtpm socket>
-tpmdev emulator,id=tpm0,chardev=chrtpm
-device tpm-tis,tpmdev=tpm0
-device vfio-pci,host=<PCI address>,id=<id>        one per assigned GPU
-object rng-random,filename=/dev/urandom,id=rng0
-device virtio-rng-pci,rng=rng0
-qmp unix:<qmp socket>,server,wait=off
-chardev socket,id=console0,path=<console socket>,server=on,wait=off,logfile=<serial log>
-serial chardev:console0
-nographic
```

With Secure Boot, `-global driver=cfi.pflash01,property=secure,value=on` locks
the vars drive to the firmware. A VM attached through `AttachNetwork` uses
`-netdev tap` on the attached TAP device instead of the bridge helper.

An aarch64 guest, the default on an arm64 host such as the Raspberry Pi 4, runs
`qemu-system-aarch64` with:

- `-machine virt,gic-version=host` under KVM, so the guest gets the host's
  own GIC (the Raspberry Pi 4's GIC-400 is GICv2 only), and
  `virt,gic-version=3` without;
- `-cpu host` under KVM, `cortex-a72` without;
- a virtio boot disk (`virtio-blk-pci`);
- the same two pflash drives, carrying AAVMF;
- `-device tpm-tis-device` for the vTPM.

No guest gets a folder of its host. The finished command is checked before
QEMU starts, and a 9p, virtio-fs, USB media or FAT-folder device, or a folder
served by user networking, is refused with `ErrSharedFolderRefused`. The
network mode is `none`, `user`, `bridge` or `tap`, and `tap` needs its device;
other text is refused. A running guest can be given a `virtio-blk-pci` or
`virtio-net-pci` device and no other type. A receiving host refuses an unknown
network mode or a malformed MAC address before it issues a certificate. To
share files, mount a share from inside the guest.

KVM runs only when `enablekvm` is set, the guest architecture matches the
host's, and `/dev/kvm` opens read-write. When `enablekvm` is set but
`/dev/kvm` is missing or not accessible (a CI runner or container without
the device), the VM runs TCG instead of failing to start: no `-enable-kvm`,
`-cpu max` for x86_64 (TCG cannot take `-cpu host`), and `virt,gic-version=3`
with `cortex-a72` for aarch64. platformd logs one warning naming the reason
each time it builds that command line. A guest of a foreign architecture
always runs TCG, without probing the device.

The arch keys and their defaults are in
[engineering.md §4](engineering.md#4-configuration).

### UEFI Boot

OVMF (x86_64) and AAVMF (aarch64) firmware provide UEFI boot with optional
Secure Boot. Each instance gets its own copy of the vars template. The defaults:

| Guest | Firmware | Secure Boot firmware | Vars template |
|---|---|---|---|
| x86_64 | `/usr/share/OVMF/OVMF_CODE_4M.fd` | `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd` | `/usr/share/OVMF/OVMF_VARS_4M.fd` |
| aarch64 | `/usr/share/AAVMF/AAVMF_CODE.fd` | the same | `/usr/share/AAVMF/AAVMF_VARS.fd` |

## swtpm Integration

```
Create VM ──▶ provision the vTPM state
Start VM  ──▶ start swtpm ──▶ wait for its socket ──▶ start QEMU
Stop VM   ──▶ QEMU exits  ──▶ stop swtpm
Delete VM ──▶ stop swtpm  ──▶ remove the work directory
```

The vTPM state lives in the profile's bundle, in the vTPM service's storage, and
stays when the VM is deleted.
[swtpm integration](engineering.md#swtpm-integration) holds the state files, the socket
path rules and the swtpm configuration.

## Network Integration

A created VM gets one NIC on the configured bridge (`NetworkBridge`).
`AttachNetwork` and `DetachNetwork` give an instance an OVS port instead. They
are methods of `Orchestrator`; no API operation calls them.

`AttachNetwork`:

1. create the TAP device and add it to the OVS bridge, with its VLAN tag;
2. record the attachment on the instance;
3. with port authentication on, set the port to `provisioning`
   (`SetProvisioningState`), and remove the TAP device and OVS port again when
   that fails.

`DetachNetwork` removes the port's authentication, then the OVS port and TAP
device, then the attachment.

## 802.1X Port Authentication

With `PortAuthEnabled`, `compute` drives the SDN policy engine at three points:

| Point | Call | Port state |
|---|---|---|
| `AttachNetwork` | `SetProvisioningState` | `provisioning`: attached, waiting for enrollment |
| `ActivateInstance` | `ActivatePort` | policy applied; the instance records `port_state=authorized` and its VLAN |
| `DetachNetwork`, `Delete` | `RemovePortAuth` | removed from the engine |

`PolicyEngine` is required when `PortAuthEnabled` is set. The states, VLANs and
flows belong to SDN: see
[802.1X network attachment](engineering.md#8021x-network-attachment) and
[`docs/sdn/engineering.md`](../sdn/engineering.md#8021x-port-authentication-in-the-policy-engine).

## Instance Configuration

### OrchestratorConfig

```go
type OrchestratorConfig struct {
    Type            ComputeType   // vm, container
    WorkDir         string        // Base work directory
    DefaultMemory   int           // Default RAM (MB)
    DefaultCPUs     int           // Default CPU cores
    DefaultDiskSize string        // Default disk size
    MaxInstances    int           // Maximum instances
    EnableKVM       bool          // KVM acceleration
    NetworkBridge   string        // Bridge name
    OVSSocketPath   string        // OVSDB socket
    Arch            qemu.Arch     // Guest architecture; empty: the host's
    QEMUBinary      string        // QEMU executable
    OVMFCode        string        // UEFI firmware
    OVMFCodeSecure  string        // Secure Boot firmware
    OVMFVars        string        // NVRAM template
    OVMFSNP         string        // SEV-SNP firmware (-bios), no default
    AutoCleanup     bool
    Debug           bool

    // Port authentication
    PolicyEngine    policy.PolicyEngine
    PortAuthEnabled bool

    // Migration
    SharedStorage          *SharedStorageConfig
    MigrationCoordinator   MigrationCoordinator
    MigrationTLS           MigrationTLSProvider
    MigrationAppraiser     MigrationDestinationAppraiser
    MigrationListenAddress string

    // Provider selection
    Provider ProviderKind
    AWS      *AWSProviderConfig
    GCP      *GCPProviderConfig
    Azure    *AzureProviderConfig
}
```

Which of these `platformd` reads from its configuration file is in
[engineering.md §4](engineering.md#4-configuration).

### InstanceConfig

```go
type InstanceConfig struct {
    Memory          int               // RAM (MB)
    CPUs            int               // CPU cores
    DiskPath        string            // Disk image path
    DiskSize        string            // Disk size
    WorkDir         string            // Work directory
    SecureBoot      bool              // UEFI Secure Boot
    EnableKVM       bool              // KVM acceleration
    TPMEnabled      bool              // vTPM
    NetworkMode     string            // "bridge" for a VM the orchestrator creates
    MACAddress      string            // Network MAC
    BootMode        string            // install, boot, pxe
    ISOPath         string            // Installation ISO
    AdditionalDisks []string          // Extra disk images
    GPUs            []string          // Host GPUs to assign
    SNP             *SNPConfig        // AMD SEV-SNP guest
    Environment     map[string]string // Container environment
    Description     string            // Operator's description
    Labels          map[string]string // Operator's labels
    Metadata        map[string]string // Additional key-value data
}
```

A create request (`VMSpec`) takes the boot modes `boot` and `pxe` only.

## Thread Safety

- The orchestrator's `mu` guards the instances map, so instances can be created,
  started, stopped and queried concurrently.
- Each `qemuInstance` has a `mu` that guards its own state.
- `LifecycleManager.mu` guards the state transitions.

## Error Handling

### Typed Errors

```go
var (
    ErrInstanceNotFound           = errors.New("instance not found")
    ErrInstanceAlreadyExists      = errors.New("instance already exists")
    ErrInstanceNotRunning         = errors.New("instance is not running")
    ErrInstanceNotSuspended       = errors.New("instance is not suspended")
    ErrInstanceAlreadyRunning     = errors.New("instance is already running")
    ErrInvalidConfiguration       = errors.New("invalid configuration")
    ErrInvalidInstanceID          = errors.New("invalid instance ID")
    ErrInvalidProfile             = errors.New("invalid device profile")
    ErrNetworkAttachmentFailed    = errors.New("network attachment failed")
    ErrNetworkDetachmentFailed    = errors.New("network detachment failed")
    ErrOrchestratorNotInitialized = errors.New("orchestrator not initialized")
    ErrUnsupportedOperation       = errors.New("unsupported operation")
    ErrUnsupportedHostArch        = errors.New("unsupported host architecture for compute VMs")
    ErrUnsupportedDiskFormat      = errors.New("unsupported disk format: internal snapshots require qcow2")
    ErrInvalidState               = errors.New("invalid instance state")
    ErrInvalidSnapshotName        = errors.New("invalid snapshot name")
    ErrSnapshotNotFound           = errors.New("snapshot not found")
    ErrTimeout                    = errors.New("operation timeout")
    ErrResourceExhausted          = errors.New("resource exhausted")
    ErrVMExitedDuringStart        = errors.New("QEMU exited during start")
    ErrMonitorNotReady            = errors.New("QMP monitor not ready")
    ErrVTPMNotAvailable           = errors.New("vTPM not available for instance")
    ErrInvalidAttestationEvidence = errors.New("invalid attestation evidence")
    ErrVTPMIdentityRequired       = errors.New("a VM with a vTPM requires a vTPM generator, but none is configured")
)
```

Migration, disk and spec errors are in [api.md](api.md) and
[VM migration](engineering.md#vm-migration).

### Rollback on Failure

```go
// Abridged from QEMUOrchestrator.Start (pkg/compute/qemu.go)
if err := qemuInst.swtpm.Start(ctx); err != nil {
    o.lifecycle.SetState(instanceID, StateError)
    return &WrappedError{Msg: "failed to start swtpm", Err: err}
}
if err := qemuInst.swtpm.WaitForSocket(5 * time.Second); err != nil {
    qemuInst.swtpm.Stop() // Rollback
    o.lifecycle.SetState(instanceID, StateError)
    return &WrappedError{Msg: "swtpm socket not ready", Err: err}
}
if err := qemuInst.vm.Start(vmCtx, bootMode); err != nil {
    cancel()
    qemuInst.swtpm.Stop() // Rollback
    o.lifecycle.SetState(instanceID, StateError)
    return &WrappedError{Msg: "failed to start VM", Err: err}
}
```

## Container Orchestrator

The daemon's compute-orchestrator slot is filled by
`container.ComputeOrchestrator` (`pkg/compute/container/compute_orchestrator.go`)
unless another provider is configured. It wraps the container `Orchestrator`
engine behind the platform-wide `compute.Orchestrator` interface, carries the OVS
network attach/detach and 802.1X port-authentication logic for containers, and
forwards the container verbs (`Logs`, `Attest`, `VerifyAttestation`,
`EvaluatePolicy`, `PullImage`, `VerifyImage`) for API-layer capability
assertions.

`platformd` gives the engine three parts: the embedded podman manager, the
container attestor on a host with a TPM, and the image digest resolver. The
engine also takes a policy evaluator, an SDN network manager and an image
manager (`WithLifecyclePolicyEvaluator`, `WithLifecycleNetworkManager`,
`WithImageManager`). `platformd` installs none of these: it evaluates no OPA
policy on a create, programs no container flows, and `VerifyImage` returns
`ErrImageManagerUnavailable`.

VM RPCs (snapshots, vTPM attestation) reach the daemon through the same slot.
The container orchestrator does not implement `compute.VMSnapshotter` or
`compute.VMAttester`, so on a container node those RPCs return typed
capability-not-supported errors.

### Embedded runtime

Containers run through `pkg/compute/podman.PodmanManager`, inside the daemon: no
Podman service and no Podman socket sits between the platform and the container.
See [Embedded Podman Runtime](engineering.md#embedded-podman-runtime).

### Event-Log Based Attestation

Containers share the host TPM, so they are attested through an event log:

- **PCR 14** (`DefaultPCRIndex`) is extended with one hash per container event;
- the **measurement log** records each event;
- verification replays the log to reconstruct the expected PCR value.

`container.HostTPMProvider` adapts the go-xkms SDK `TrustedPlatformModule` (the
host TPM, `App.TPM`) to the `orchestration.HostTPM` interface: PCR extend,
SHA-256 bank reads, IAK-signed quotes and quote signature verification.

Each hash covers the container ID, the image digest, the configuration digest
and the event type (`ComputeEntryHash`):

| Event | Digests it carries |
|---|---|
| `container_create` | image and configuration digest (see [measured field list and gaps](../attestation/workload-attestation.md#container-configuration-included-in-measurement)) |
| `container_start` | none |
| `container_stop` | none |
| `container_remove` | none |

A create or start whose event cannot be recorded fails. A stop or remove has
already happened, so a failure there is logged, and a later replay fails closed.

### Service Modes

A container runs in `embedded` mode: `platformd` manages it directly.
`standalone` is refused with `ErrStandaloneModeUnsupported`, because `platformd`
generates no init-system unit.

See [Container Orchestrator](container-orchestrator.md) for the engine's types,
measurement, networking and errors.
