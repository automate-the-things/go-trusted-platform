# Compute Orchestration Package

Unified compute orchestration interface for managing VMs and containers with integrated OVS networking.

## Features

- **Unified Interface**: Single API for VMs and containers
- **Lifecycle Management**: Create, start, stop, delete operations
- **State Machine**: Validated state transitions with lifecycle manager
- **OVS Integration**: Seamless network attachment via Open vSwitch
- **Resource Management**: CPU, memory, disk allocation
- **GPU Assignment**: `VMSpec.GPUs` passes vfio-bound host GPUs through to a trusted VM (one with a vTPM), one VM per GPU; `Instance.GPUs` is the unit's GPU manifest (PCI identifiers, class, revision, driver, IOMMU group, option ROM SHA-256) and carries each GPU's attestation report when its `GPUAttestor` collects one. The default, `PCIGPUAttestor`, asks the device: over its PCIe DOE mailbox it runs DOE discovery and, when the mailbox offers CMA/SPDM, an SPDM 1.1/1.2 exchange that collects the signed GET_MEASUREMENTS report bound to the assignment nonce (format `spdm-measurements+json`: a JSON object with `version` ("1.1" or "1.2"), `slot`, the selected `base_asym_algo`, `base_hash_algo` and `measurement_hash_algo`, and, base64-encoded, `vca` (the negotiation transcript), `measurements_request` (which carries the nonce), `measurements_response` (signed) and `certificate_chain` (the SPDM chain of the slot)). Before it returns a report it checks it: the chain's length, root hash and signatures (each certificate signed by the one before it), the leaf key against the selected algorithm, and the leaf's signature over the measurement exchange (preceded at SPDM 1.2 by the negotiation transcript); a report that does not verify is refused, never recorded `unsupported`. Whether the chain's root is the vendor's is left to the verifier of the report. It records `unsupported` only for a GPU without a DOE mailbox, without SPDM on any of its mailboxes, or without signed measurements on every one, and refuses a GPU whose report it cannot collect (`ErrGPUReportUnavailable`); `SetGPUAttestor` sets another. The canonical GPU inventory is measured into the unit's launch register (an in-memory register internal to the orchestrator; `LaunchRecord` returns it); `AttestVM` returns the vTPM quote only.
- **Typed Errors**: Reliable error handling with sentinel errors
- **Thread-Safe**: Concurrent operation support
- **Context Support**: Cancellation and timeout propagation

## Quick Start

```go
import (
    "context"
    "github.com/jeremyhahn/go-trusted-platform/pkg/compute"
    "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
    "github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// Create orchestrator
config := compute.DefaultOrchestratorConfig(compute.ComputeTypeVM)
logger := logging.DefaultLogger()
orch, err := compute.NewQEMUOrchestrator(config, logger)
if err != nil {
    panic(err)
}
defer orch.Close()

// Create instance
profile := &entities.DeviceProfile{
    ID:   1,
    Name: "test-vm",
}

ctx := context.Background()
instance, err := orch.Create(ctx, profile)
if err != nil {
    panic(err)
}

// Start instance
err = orch.Start(ctx, instance.ID)
if err != nil {
    panic(err)
}

// Attach network
err = orch.AttachNetwork(ctx, instance.ID, "vm-port-1")
if err != nil {
    panic(err)
}

// Wait for instance
err = orch.Wait(ctx, instance.ID)
if err != nil {
    panic(err)
}
```

## Architecture

### Components

- **orchestrator.go**: Core orchestrator interface
- **qemu.go**: QEMU/KVM implementation
- **lifecycle.go**: State machine and transition management
- **config.go**: Configuration structures and validation
- **types.go**: Core types and filters
- **errors.go**: Typed error definitions

### State Transitions

```
Unknown -> Creating -> Stopped -> Starting -> Running -> Stopping -> Stopped
                                                  |
                                                  v
Any State -> Error (terminal)
Stopped -> Deleting (terminal)
```

## Configuration

### Default VM Configuration

```go
config := compute.DefaultOrchestratorConfig(compute.ComputeTypeVM)
// WorkDir:         /var/lib/trusted-platform/compute
// DefaultMemory:   4096 MB
// DefaultCPUs:     runtime.NumCPU()
// DefaultDiskSize: 20G
// MaxInstances:    100
// EnableKVM:       true
// NetworkBridge:   br-int
// Arch:            x86_64 on an amd64 host, aarch64 on an arm64 host
// QEMUBinary, OVMFCode, OVMFCodeSecure, OVMFVars: the defaults for Arch
//                  (OVMF on x86_64, AAVMF on aarch64)
```

### Custom Configuration

```go
config := &compute.OrchestratorConfig{
    Type:            compute.ComputeTypeVM,
    WorkDir:         "/custom/path",
    DefaultMemory:   8192,
    DefaultCPUs:     8,
    DefaultDiskSize: "50G",
    MaxInstances:    50,
    EnableKVM:       true,
    NetworkBridge:   "br0",
    OVSSocketPath:   "/var/run/openvswitch/db.sock",
    Arch:            qemu.ArchX86_64,
    QEMUBinary:      "qemu-system-x86_64",
    OVMFCode:        "/usr/share/OVMF/OVMF_CODE_4M.fd",
    OVMFVars:        "/usr/share/OVMF/OVMF_VARS_4M.fd",
}
```

## Error Handling

All errors are typed for reliable handling:

```go
instance, err := orch.Create(ctx, profile)
if err != nil {
    switch {
    case errors.Is(err, compute.ErrResourceExhausted):
        // Too many instances
    case errors.Is(err, compute.ErrInvalidProfile):
        // Invalid device profile
    case errors.Is(err, compute.ErrInvalidConfiguration):
        // Invalid configuration
    default:
        // Other error
    }
}
```

## Testing

Run unit tests:

```bash
make test-compute
```

Generate coverage report:

```bash
make coverage-compute
```

Run with verbose output:

```bash
go test -v ./pkg/compute/...
```

The unit tests need no `swtpm`, `swtpm_setup`, `qemu-img`, OVMF firmware or
OVSDB socket: they replace each with an in-memory fake or a temp file and
never skip. The test that creates a VM against the real binaries lives in
`test/integration/vtpm/qemu_swtpm_test.go` and runs in the devcontainer with
`make integration-test-vtpm`; a missing binary or firmware file fails it.

## Implementation Status

### Completed

- [x] Core orchestrator interface
- [x] QEMU/KVM implementation
- [x] Lifecycle state machine
- [x] Configuration management
- [x] Instance filtering
- [x] OVS network integration
- [x] Error handling
- [x] Comprehensive unit tests
- [x] Thread-safe operations
- [x] Context support

### Planned

- [ ] Container orchestrator implementation
- [ ] Resource quota enforcement
- [ ] Snapshot management
- [ ] Live migration support
- [ ] Metrics collection
- [ ] Health monitoring
- [ ] Auto-scaling
- [ ] Storage pool management

## Dependencies

- `pkg/qemu`: QEMU VM management
- `pkg/sdn/ovs`: Open vSwitch integration
- `pkg/device/entities`: Device profile entities
- `pkg/logging`: Logging infrastructure

## Documentation

See [docs/compute-orchestration.md](../../docs/compute-orchestration.md) for detailed documentation.

## License

Apache-2.0
