# Embedded Podman Runtime

> **Status: REFERENCE** · Last verified: 2026-12-23
> How `pkg/compute/podman`, the embedded OCI runtime under the container orchestrator, works and what it does not do.

## Overview

The `pkg/compute/podman` package manages containers by running an OCI runtime
(crun or runc) directly. It talks to no container daemon and opens no daemon
socket. Image pulls run the host's `podman` or `skopeo` command.

[What the Runtime Does Not Do](#what-the-runtime-does-not-do) lists the parts of
the interface that have no effect.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          Embedded Podman Runtime                        │
│  (pkg/compute/podman)                                                   │
│                                                                         │
│  ┌───────────────────┐   ┌───────────────────┐   ┌───────────────────┐  │
│  │  PodmanManager    │   │     Runtime       │   │ ContainerAttestor │  │
│  │                   │   │                   │   │                   │  │
│  │  • Create/Start   │   │  • OCI Spec Gen   │   │  • OnStart/Stop   │  │
│  │  • Stop/Remove    │   │  • crun/runc exec │   │  • TPM Extend     │  │
│  │  • List/Inspect   │   │  • State Tracking │   │  • Quote/Verify   │  │
│  └────────┬──────────┘   └────────┬──────────┘   └────────┬──────────┘  │
│           │                       │                       │             │
│           └───────────────────────┼───────────────────────┘             │
│                                   │                                     │
│                           ┌───────▼───────┐                             │
│                           │  OCI Runtime  │                             │
│                           │  (crun/runc)  │                             │
│                           └───────────────┘                             │
└─────────────────────────────────────────────────────────────────────────┘
```

## Key Interfaces

### PodmanManager Interface

```go
type PodmanManager interface {
    // Initialize initializes the embedded runtime
    Initialize(ctx context.Context) error

    // Image operations
    PullImage(ctx context.Context, imageRef string) error
    ListImages(ctx context.Context) ([]*Image, error)
    InspectImage(ctx context.Context, imageRef string) (*Image, error)
    RemoveImage(ctx context.Context, imageRef string, force bool) error

    // Container operations
    CreateContainer(ctx context.Context, config *ContainerConfig) (*Container, error)
    StartContainer(ctx context.Context, id string) error
    StopContainer(ctx context.Context, id string, timeout *int) error
    RemoveContainer(ctx context.Context, id string, force bool) error
    InspectContainer(ctx context.Context, id string) (*Container, error)
    ListContainers(ctx context.Context, all bool) ([]*Container, error)
    WaitContainer(ctx context.Context, id string) (int, error)
    GetContainerLogs(ctx context.Context, id string, follow bool, since *time.Time) (*ContainerLogs, error)

    // Attestation (optional - set via WithAttestor)
    SetAttestor(attestor ContainerAttestor)
    GetAttestor() ContainerAttestor

    // Lifecycle
    Close() error
    IsInitialized() bool
}
```

### ContainerAttestor Interface

```go
type ContainerAttestor interface {
    // OnContainerStart measures container at startup
    OnContainerStart(ctx context.Context, container *Container) error

    // OnContainerStop records container stop measurement
    OnContainerStop(ctx context.Context, container *Container) error

    // GetContainerQuote generates TPM quote for container
    GetContainerQuote(ctx context.Context, containerID string, nonce []byte) (*ContainerQuote, error)

    // GetMeasurementLog returns measurement log for container
    GetMeasurementLog(ctx context.Context, containerID string) ([]*ContainerMeasurement, error)

    // VerifyQuote verifies a container quote against expected PCR
    VerifyQuote(ctx context.Context, quote *ContainerQuote, expectedPCR []byte) error
}
```

## Configuration

### PodmanConfig

Top-level configuration for the embedded runtime:

```go
type PodmanConfig struct {
    // Storage paths
    StorageRoot string  // Default: /var/lib/containers/storage
    RunRoot     string  // Default: /run/containers/storage
    TmpDir      string  // Default: /run/libpod

    // Storage driver (overlay, vfs, btrfs, zfs, devmapper)
    GraphDriver string  // Default: overlay

    // OCI Runtime (crun, runc, youki, runsc, kata)
    OCIRuntime string   // Default: crun

    // Cgroup manager (systemd, cgroupfs); validated, not used
    CgroupManager string  // Default: systemd

    // Events logger (file, journald, none); not used
    EventsLogger string   // Default: file

    Namespace          string  // Not used
    NetworkConfigDir   string  // Default: /etc/cni/net.d; not used
    DefaultNetworkMode string  // Default: bridge
    DefaultImage       string
    Debug              bool

    // Timeouts
    Timeout     time.Duration  // Default: 30s; validated, not used
    StopTimeout int            // Default: 10 (seconds)

    // Limits
    MaxContainers int  // Default: 100

    // TPM access. This is a default for the container specification, which
    // ComputeOrchestrator.buildContainerSpec copies into
    // OrchestratorContainerSpec.TPMAccess before the container is measured.
    // It is not carried into RuntimeConfig or ManagerConfig.
    EnableTPMAccess bool  // Default: false

    // Registry configuration; not used
    RegistryAuth       map[string]*RegistryCredentials
    InsecureRegistries []string
}
```

### RuntimeConfig

Low-level runtime configuration:

```go
type RuntimeConfig struct {
    Root            string  // Container storage root
    RunRoot         string  // Runtime state directory
    TmpDir          string  // Temporary files directory
    GraphDriverName string  // Storage driver name
    StaticDir       string  // Static libpod data
    VolumePath      string  // Volume storage path
    OCIRuntime      string  // OCI runtime binary
    ImageStorePath  string  // Image storage path
}
```

The runtime carries no TPM default. `/dev/tpm0` is granted only by
`ContainerConfig.TPMAccess`, which the orchestrator derives from the measured
`/dev/tpm0` mount (`PodmanContainerConfig.GrantsTPMDevice`). A caller that wants
a default puts it in the specification, where it is measured, before the
container is created.

`NewRuntime` requires the OCI runtime binary on `PATH` and returns
`ErrOCIRuntimeNotFound` without it.

## Usage

### Basic Container Lifecycle

```go
// Create manager with default configuration
config := podman.DefaultPodmanConfig()
manager, err := podman.NewPodmanManager(config.ToManagerConfig())
if err != nil {
    return err
}

// Initialize the embedded runtime
ctx := context.Background()
if err := manager.Initialize(ctx); err != nil {
    return err
}
defer manager.Close()

// Pull image
if err := manager.PullImage(ctx, "docker.io/library/alpine:latest"); err != nil {
    return err
}

// Create container
containerConfig := &podman.ContainerConfig{
    Name:    "my-container",
    Image:   "docker.io/library/alpine:latest",
    Command: []string{"/bin/sh", "-c", "echo hello"},
}

container, err := manager.CreateContainer(ctx, containerConfig)
if err != nil {
    return err
}

// Start container
if err := manager.StartContainer(ctx, container.ID); err != nil {
    return err
}

// Wait for completion
exitCode, err := manager.WaitContainer(ctx, container.ID)

// Cleanup
timeout := 10
manager.StopContainer(ctx, container.ID, &timeout)
manager.RemoveContainer(ctx, container.ID, false)
```

### With TPM Attestation

```go
// Create manager with attestor
manager, _ := podman.NewPodmanManager(
    config.ToManagerConfig(),
    podman.WithAttestor(myAttestor),
    podman.WithManagerLogger(logger),
)

// The attestor measures the container after each start and stop
if err := manager.StartContainer(ctx, id); err != nil {
    return err
}
// TPM PCR 14 extended, measurement log updated
```

`platformd` does not use this attestor. The container orchestrator measures the
configuration before the container runs; see
[Container Orchestrator](container-orchestrator.md).

## Container Configuration

### ContainerConfig Fields

```go
type ContainerConfig struct {
    Name        string              // Container name (required, unique)
    Image       string              // Image reference (required)
    Command     []string            // Command to run (default /bin/sh)
    Entrypoint  []string            // Not applied
    Environment map[string]string   // Environment variables
    Labels      map[string]string   // Container labels
    Mounts      []Mount             // Volume/bind mounts
    Ports       []PortMapping       // Not applied
    Resources   *ResourceLimits     // Resource limits
    TPMAccess   bool                // TPM device access
    NetworkMode string              // Not applied
    User        string              // Not applied
    WorkDir     string              // Working directory (default /)
    Hostname    string              // Container hostname
    Privileged  bool                // Privileged mode
    ReadOnly    bool                // Read-only root filesystem
    AutoRemove  bool                // Not applied
    StopTimeout *int                // Not applied; pass the timeout to StopContainer
    CapAdd      []string            // Linux capabilities to add (ignored if Privileged)
    CapDrop     []string            // Linux capabilities to drop (ignored if Privileged)
    SecurityOpt []string            // Not applied
    DNS         []string            // Not applied
    DNSSearch   []string            // Not applied
}
```

### Resource Limits

```go
type ResourceLimits struct {
    MemoryLimit       int64    // Memory limit in bytes
    MemoryReservation int64    // Memory soft limit in bytes
    MemorySwap        int64    // Memory+swap limit in bytes
    CPUQuota          int64    // CPU quota (microseconds per period)
    CPUPeriod         int64    // CPU CFS period (microseconds)
    CPUShares         int64    // CPU shares (relative weight)
    CPUs              float64  // Not applied; use CPUQuota and CPUPeriod
    PidsLimit         int64    // Process limit
}
```

### TPM Device Access

`TPMAccess` gives the container the host's TPM device:

```go
config := &podman.ContainerConfig{
    Name:      "tpm-aware-container",
    Image:     "my-app:latest",
    TPMAccess: true,  // Adds the /dev/tpm0 device (char 10:224)
}
```

## What the Runtime Does Not Do

- **Root filesystem**: `CreateContainer` creates an empty
  `<RunRoot>/bundles/<id>/rootfs` directory and writes `config.json` beside it.
  It does not unpack the image. A command starts only if it is reachable through
  a mount.
- **Images**: `PullImage` runs `podman pull`, or
  `skopeo copy docker://… dir:<ImageStorePath>/<name>` when that fails, and
  returns `ErrImagePullFailed` when neither works. `ListImages` returns an empty
  list and `InspectImage` returns the reference it was given.
- **Logs**: `GetContainerLogs` returns empty logs.
- **Network**: each container gets new pid, network, ipc, uts and mount
  namespaces. No network is set up in the network namespace.
- **Container limit**: at `MaxContainers`, `CreateContainer` returns a
  `ContainerError` that wraps `ErrContainerAlreadyExists`.

## Package Structure

```
pkg/compute/podman/
├── config.go           # Configuration types (PodmanConfig, ManagerConfig)
├── manager.go          # PodmanManager implementation
├── manager_ops.go      # PodmanManager operations
├── runtime.go          # Embedded OCI runtime (crun/runc invocation)
├── types.go            # Container, Image, and related types
├── attestation.go      # ContainerAttestor interface and types
├── attach.go           # Container attach
├── exec.go             # Container exec
├── metrics.go          # Container metrics
├── pty_linux.go        # PTY support (pty_other.go elsewhere)
├── errors.go           # Typed error definitions
└── *_test.go           # Unit tests
```

## Error Handling

Callers match the sentinel errors with `errors.Is` and the types with `errors.As`:

```go
var (
    ErrClientNotConnected       = errors.New("client not connected")
    ErrImageNotFound            = errors.New("image not found")
    ErrContainerNotFound        = errors.New("container not found")
    ErrContainerAlreadyExists   = errors.New("container already exists")
    ErrContainerNotRunning      = errors.New("container is not running")
    ErrContainerAlreadyRunning  = errors.New("container is already running")
    ErrInvalidContainerConfig   = errors.New("invalid container configuration")
)

// Wrapped errors for context
type ImageError struct {
    ImageRef  string
    Operation string
    Err       error
}

type ContainerError struct {
    ContainerID string
    Operation   string
    Err         error
}

type RuntimeError struct {
    Operation string
    Err       error
}

type ConfigValidationError struct {
    Field   string
    Message string
}
```

## Security Considerations

### Trust Boundary

The manager, the runtime and the attestor run in the calling process, which is
`platformd` when the container orchestrator uses them. The OCI runtime is a
separate host binary that this process executes, and the host's `podman` or
`skopeo` pulls the images. All of them belong to the trusted base.

### Measurements

With a `ContainerAttestor` set (`podman.WithAttestor`):

- `OnContainerStart` runs after the container has started. It extends PCR 14
  with a SHA-256 digest over the container ID, the image reference, the image
  digest if known, the name, the command and the creation time.
- `OnContainerStop` extends PCR 14 with a digest over the container ID, the exit
  code and the finish time.
- Both events go into the container's measurement log.
- `VerifyQuote` compares the quote's PCR value with the expected one and replays
  the measurement log. The caller verifies the quote signature.

## OCI Runtime Support

`PodmanConfig.Validate` accepts `crun` (default), `runc`, `youki`, `runsc` and
`kata`.

## See Also

- [Container Orchestrator](container-orchestrator.md) - Higher-level orchestration
- [Architecture](architecture.md) - Overall compute architecture
- [TPM Attestation](../tpm/attestation.md) - TPM measurement details
