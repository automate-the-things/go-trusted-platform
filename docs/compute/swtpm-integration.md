# SWTPM Integration with QEMU Orchestrator

> **Status: REFERENCE** · Last verified: 2026-12-23
> How `pkg/compute` (the QEMU orchestrator) provisions and runs a `pkg/swtpm` instance for a VM.

## Overview

The QEMU orchestrator gives a VM a TPM 2.0 device backed by a software TPM
(swtpm), unless the VM is created with the TPM disabled. The orchestrator
initializes the TPM state, starts swtpm before the guest and stops it when the
guest exits.

## Architecture

### Components

1. **QEMUOrchestrator**: manages the VM instances
2. **qemuInstance**: holds its swtpm as the `tpmEmulator` interface
   (`swtpm tpmEmulator`)
3. **swtpm.SWTPM**: the implementation in `pkg/swtpm`, the default
   `tpmEmulator` that the orchestrator's `emulatorFor` seam opens

`Create` sources the swtpm in `provisionVTPM` (`pkg/compute/qemu.go`):

- **vTPM generator configured**: the VM gets the device profile's `pkg/vtpm`
  bundle, looked up or generated on first use, with a CA-issued EK. State lives
  in `{bundle StoragePath}/tpm/` and the socket is the bundle's `SocketPath`.
  `platformd` configures the generator when its vTPM service exists.
- **No generator**: the VM gets an anonymous swtpm in `{workDir}/tpm/` with no
  EK identity, and a warning is logged. A VM that uses Secure Boot, or a profile
  that carries `EKCert` or `EKSerial`, fails with `ErrVTPMIdentityRequired`
  instead.

### Lifecycle Flow

```
Create VM → open or generate the TPM state
                ↓
Start VM → start swtpm → wait for the socket → start QEMU
                ↓
VM running → swtpm running
                ↓
VM exits → stop swtpm → record the exit
                ↓
Delete VM → stop swtpm → remove the VM's work directory
```

## Configuration and Lifecycle

### TPM Configuration

| Setting | Value |
|---------|-------|
| TPM version | 2.0 |
| PCR banks | SHA-256 |
| Mode | QEMU mode: `--ctrl type=unixio` |
| Log level | 20 |
| State directory | `{workDir}/tpm/` (anonymous) or `{bundle StoragePath}/tpm/` |
| Socket path | `{workDir}/tpm/swtpm.sock` (anonymous) or the bundle's `SocketPath` |

### Creation

- Creates the TPM state directory
- Runs `swtpm_setup` if the state is not initialized; existing state is reused

### Startup

- Starts swtpm before QEMU
- Waits up to 5 seconds for the socket
- Passes the socket path to QEMU via `-chardev` and `-tpmdev`

### Shutdown

- Stops swtpm when the VM exits: SIGTERM, then SIGKILL after 5 seconds
- Keeps the TPM state for the next boot

### Deletion

- Stops swtpm if it still runs
- Removes the VM's work directory, and with it the state of an anonymous swtpm
- Leaves a vTPM bundle in place; its state belongs to the device profile

## Usage

### Basic Example

```go
// Create orchestrator
config := DefaultOrchestratorConfig(ComputeTypeVM)
orch, err := NewQEMUOrchestrator(config, logger)

// Create a VM; it gets a TPM
profile := &entities.DeviceProfile{
    Name: "my-vm",
}
instance, err := orch.Create(ctx, profile)
// The TPM state is initialized

// Start the VM; swtpm starts first
err = orch.Start(ctx, instance.ID)
// swtpm is running and connected to QEMU

// Stop the VM; swtpm stops when it exits
err = orch.Stop(ctx, instance.ID)

// Delete the VM; an anonymous swtpm's state goes with it
err = orch.Delete(ctx, instance.ID)
```

### TPM Socket Path

The TPM socket path is stored in instance metadata:

```go
instance, err := orch.Get(ctx, instanceID)
tpmSocket := instance.Metadata["tpm_socket"]
```

`Start` updates this value, and the path QEMU receives, to the socket swtpm
listens on (see [Long Socket Paths](#long-socket-paths)). A VM on a vTPM bundle
also carries the bundle's ID in `Metadata["vtpm_bundle_id"]`.

### Disabling TPM

The per-instance switch is `VMSpec.DisableTPM` (`pkg/compute/vm_create.go`),
which the daemon sets from a CreateVM request carrying `tpm.enabled: false`
(`platformctl compute create --tpm=false`). `CreateWithSpec` sets
`TPMEnabled: !spec.DisableTPM` and, when it is enabled, provisions the TPM
before it returns; plain `Create` is `CreateWithSpec` with an empty `VMSpec`,
so it always gets a TPM. `Start` launches swtpm whenever the
instance holds one, so setting `instance.Config.TPMEnabled = false` after
`Create` has no effect.

## Implementation Details

### createSWTPM Helper

```go
func (o *QEMUOrchestrator) createSWTPM(ctx context.Context, instanceID, workDir string) (tpmEmulator, error)
```

Creates and initializes the anonymous swtpm instance:
1. Creates the `{workDir}/tpm/` directory
2. Configures swtpm with QEMU mode enabled
3. Initializes the TPM state using `swtpm_setup`, unless it is already initialized
4. Returns the configured swtpm instance

### Start Sequence

1. Check the instance state (must be `StateStopped`)
2. Set the state to `StateStarting`
3. Start the swtpm daemon
4. Wait for its socket (5 s timeout)
5. Start QEMU
6. Wait for the QMP monitor (30 s timeout)
7. Set the state to `StateRunning`

### VM Exit

A background goroutine waits for the QEMU process. When it exits, the goroutine
stops swtpm and records the exit on the instance.

### Error Handling

A failure of swtpm, its socket, QEMU or the monitor sets the instance to
`StateError` and stops swtpm. A missing `swtpm` binary is reported as
`ErrSWTPMNotInstalled`.

## Testing

### Unit Tests

`pkg/compute/qemu_swtpm_test.go` replaces swtpm, swtpm_setup and qemu-img
with in-memory fakes through the orchestrator's `emulatorFor` and
`createDisk` seams, so the tests need none of the binaries and never skip:

- `TestQEMUOrchestrator_SWTPM_Create`: TPM state, socket metadata, disk, Delete
- `TestQEMUOrchestrator_SWTPM_DeleteStopsRunningSWTPM`: Delete stops swtpm
- `TestQEMUOrchestrator_SWTPM_CreateHelper`: state reuse without re-initializing
- `TestQEMUOrchestrator_SWTPM_CreateHelperErrors`: open, setup and directory failures
- `TestQEMUOrchestrator_SWTPM_MultipleInstances`: one socket and state directory per VM
- `TestQEMUOrchestrator_SWTPM_StatePermissions`: permissions of the state directory
- `TestQEMUOrchestrator_SWTPM_CleanupOnError`: no instance kept after a failure
- `TestQEMUOrchestrator_SWTPM_Bundle`: a VM boots against its profile's vTPM bundle

```bash
make test-pkg PKG=./pkg/compute/ TESTFLAGS=-run=TestQEMUOrchestrator_SWTPM
```

### Integration Tests

`test/integration/vtpm/qemu_swtpm_test.go` creates and deletes a VM with
the real swtpm_setup, qemu-img and OVMF firmware. It runs in the
devcontainer, and a missing binary fails it:

```bash
make integration-test-vtpm
```

## Requirements

### System Dependencies
- `swtpm` - Software TPM emulator
- `swtpm_setup` - TPM state initialization tool
- `qemu-system-x86_64` (amd64 host) or `qemu-system-aarch64` (arm64 host) -
  QEMU virtualization

### Installation

```bash
# Debian/Ubuntu
sudo apt-get install swtpm swtpm-tools qemu-system-x86

# Fedora/RHEL
sudo dnf install swtpm swtpm-tools qemu-kvm

# Alpine arm64 (the Raspberry Pi 4 compute template)
apk add qemu-system-aarch64 qemu-img swtpm swtpm-tools aavmf
```

## QEMU Integration

The swtpm socket is passed to QEMU using:

```bash
qemu-system-x86_64 \
  -chardev socket,id=chrtpm,path=/path/to/swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  ...
```

On aarch64 the front-end is `-device tpm-tis-device` (`pkg/qemu/arch.go`).
`pkg/qemu` adds these arguments only if the socket exists when QEMU starts.
Otherwise the guest boots without a TPM.

This creates a TPM 2.0 device at `/dev/tpm0` inside the guest VM.

## State Persistence

### State Files

The state directory contains:
- `tpm2-00.permall` - permanent state
- `.lock` - lock file
- `swtpm.sock` - Unix socket of an anonymous swtpm, present while swtpm runs
- `swtpm.log` - swtpm log, always beside the socket

`swtpm_setup` writes to a private `.swtpm-init-*` directory beside the state
directory, and its output is copied into the state directory.

### Long Socket Paths

A Unix socket path must be shorter than 104 bytes (`unixSocketPathMax`,
`pkg/swtpm`). swtpm runs in the state directory when the socket path fits.
When it does not fit, `Start` creates a private run directory with a short name
(`.s` and a random suffix) two levels above the state directory:

- The state files are copied into it, and swtpm runs there with its socket
  (`s.sock`) and log
- `Stop` copies the `tpm2-*` and `.lock` files back and removes the run directory

If that path is still too long, `Start` fails with `ErrSocketPathTooLong`; use a
shorter compute work directory. swtpm never uses the system temporary directory.

## Security Considerations

- Each vTPM bundle, and each anonymous swtpm, has its own state directory and socket
- The state directory has mode 0700; the state files and the log have mode 0600
- `pkg/swtpm` refuses a state path that is a symbolic link or that the process
  does not own (`ErrNotOwned`)
- The state is not encrypted at rest by the orchestrator
- A VM with a vTPM cannot be migrated ([VM Migration](migration.md))

## Troubleshooting

### swtpm not starting
- Check if swtpm is installed: `which swtpm`
- Check logs: `swtpm.log` beside the socket named in `Metadata["tpm_socket"]`
- Verify that the state directory belongs to the daemon's user and has mode 0700

### Socket not ready
- Check that the socket file exists beside the log
- Verify swtpm process is running: `ps aux | grep swtpm`
- Check for SELinux/AppArmor denials

### TPM not visible in VM
- Verify QEMU sees TPM: Check QEMU command line
- Check guest OS: `ls -la /dev/tpm0`
- Verify OVMF firmware supports TPM

## References

- [swtpm GitHub](https://github.com/stefanberger/swtpm)
- [TPM 2.0 Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [QEMU TPM Documentation](https://qemu.readthedocs.io/en/latest/specs/tpm.html)
