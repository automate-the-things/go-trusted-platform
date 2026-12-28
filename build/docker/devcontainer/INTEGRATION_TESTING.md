# Integration Testing with Enhanced DevContainer

## Overview

The enhanced devcontainer provides a complete, isolated environment for running integration tests that require:
- Software TPM (swtpm)
- QEMU virtual machines with KVM acceleration
- Open vSwitch for SDN/networking
- Full kernel module support

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│ Host System                                                  │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ DevContainer (Privileged)                            │  │
│  │                                                       │  │
│  │  ┌─────────────┐  ┌──────────────┐  ┌────────────┐ │  │
│  │  │ OVS         │  │ QEMU/KVM     │  │ swtpm      │ │  │
│  │  │ Services    │  │ VMs          │  │ Instances  │ │  │
│  │  │             │  │              │  │            │ │  │
│  │  │ ovsdb-      │  │ VM1 ───┐     │  │ TPM0       │ │  │
│  │  │  server     │  │        │     │  │ TPM1       │ │  │
│  │  │ ovs-        │  │ VM2 ───┼─────┼──│ TPM2       │ │  │
│  │  │  vswitchd   │  │        │     │  │            │ │  │
│  │  │             │  │ VM3 ───┘     │  │            │ │  │
│  │  └─────────────┘  └──────────────┘  └────────────┘ │  │
│  │                                                       │  │
│  │  ┌──────────────────────────────────────────────┐   │  │
│  │  │ Go Test Harness                              │   │  │
│  │  │  • Creates VMs                               │   │  │
│  │  │  • Manages OVS bridges/ports                 │   │  │
│  │  │  • Coordinates test execution                │   │  │
│  │  │  • Validates state transitions               │   │  │
│  │  └──────────────────────────────────────────────┘   │  │
│  │                                                       │  │
│  └───────────────────────────────────────────────────────┘  │
│                                                              │
│  Devices: /dev/kvm, /dev/net/tun                           │
└─────────────────────────────────────────────────────────────┘
```

## Running the Suites

Most Go suites under `test/integration` run through one runner,
`run-integration-tests.sh`, from a `make integration-test-<key>` target:

```bash
make integration-test              # the runner's `all` target (its ALL_TARGETS), in an image it builds itself
make integration-test-<key>        # one suite; <key> is a TARGET_PACKAGES key in the runner
```

The runner starts OVS, swtpm and a shared `platformd`, then runs
`go test` with the tags `make` hands it (`integration` plus
`make -s print-build-tags`). The keys in its `TARGET_NO_DAEMON` map skip the
shared `platformd`; `TARGET_RUN` narrows a slice with `-run`, and `TARGET_ENV`
sets the environment a suite needs (`ipxe` and `ipxe-dhcp` get
`IPXE_DHCP_ENABLED=1`, so their DHCP tests run against a real server instead
of failing). `docs/test/integration.md` lists the targets, what
`make integration-test` leaves out, and the three directories this container
does not run (`secureboot/hardware`, `compute-aws`, `diskimage/userspace`).

The `run-tests.sh` scripts beside some suites predate the runner. No target
calls them; they derive their tags from `make -s print-build-tags` the same
way, but they skip the runner's shared bring-up.

## Test Categories

### 1. SDN/OVS Tests (`test/integration/sdn/`)

**Purpose**: Validate network virtualization, OpenFlow rules, and OVS integration

**What's Tested**:
- Bridge creation and deletion
- Port management (tap, internal, veth)
- OpenFlow rule installation and verification
- Flow table management
- ARP handling (native and OpenFlow)
- Network policy enforcement
- State transitions

**Run Command**:
```bash
make integration-test-sdn-full
```

**Requirements**:
- `/dev/net/tun` device
- Privileged mode
- NET_ADMIN capability

**Example Test**:
```go
func TestBridgeCreation(t *testing.T) {
    requireOVSForTest(t)

    bridgeName := "test-br0"
    defer cleanupBridge(t, bridgeName)

    err := createBridge(bridgeName)
    require.NoError(t, err, "Failed to create bridge")

    exists, err := bridgeExists(bridgeName)
    require.NoError(t, err)
    assert.True(t, exists, "Bridge should exist after creation")
}
```

### 2. vTPM Tests (`test/integration/vtpm/`)

**Purpose**: Validate the vTPM service, swtpm and QEMU VMs with a vTPM

**What's Tested**:
- swtpm start, stop and PCR banks
- VM boot with vTPM attached
- vTPM bundles and templates: create, get, list, delete, clone, export, import
  and validate, through the CLI and the REST, gRPC, QUIC, MCP and Unix socket APIs
- Seal and unseal, with and without a PCR policy
- PCR read and extend
- Quotes

**Run Command**:
```bash
make integration-test-vtpm
```

**Requirements**:
- swtpm binary (a swtpm that does not start fails the target)
- QEMU
- `/dev/kvm` (optional, for speed)

**Example Test**:
```go
func TestVMWithTPM(t *testing.T) {
    // Test boots VM with vTPM, performs attestation
    vm := qemu.NewVM("test-vm")
    vm.WithTPM(swtpm.NewInstance())
    vm.Boot()
    defer vm.Shutdown()

    attestation := vm.Attest()
    assert.NotEmpty(t, attestation.Quote)
}
```

### 3. Device Profile Tests (`test/integration/sdn/network_provisioning_test.go`)

**Purpose**: Validate how a device profile becomes network configuration
(`TestDeviceProfileToNetworkConfig`). The policy engine's port
state-machine transitions run in memory as unit tests in
`pkg/sdn/policy/state_transition_test.go`. `TestNetworkProvisioningFlow`, in
the same file as the profile test, moves a port from the provisioning to the
production bridge and to quarantine; the SDN targets run it.

**What's Tested**:
- The profile's provisioning network configuration
- The profile's production network configuration
- The profile's ACL rules applied as OpenFlow entries
- VLAN assignment per phase

**Run Command**:
```bash
make integration-test-device-profile
```

**Requirements**:
- OVS running
- `/dev/net/tun`
- Privileged mode

### 4. E2E Tests (`make integration-test-e2e`)

**Purpose**: Full end-to-end provisioning-to-production workflow

**What's Tested**, phase by phase:
1. Infrastructure: bridges, OVMF, server and client VM setup, policy engine
2. The server VM boots and prints its boot marker on the serial console
3. The client VM boots, attests, enrolls through ACME and prints its enrollment
   marker
4. The client's port moves from the provisioning to the production network
5. The port state, its policy, its bridge and the running VMs are checked

A phase that fails stops the ones after it.

**Run Command**:
```bash
make integration-test-e2e
```

**Requirements**:
- All of the above
- `/dev/kvm` strongly recommended
- For the full run, the server and client ISOs in `INTEGRATION_TEST_SERVER_ISO`
  and `INTEGRATION_TEST_CLIENT_ISO`, and the text each prints when it is done in
  `INTEGRATION_TEST_SERVER_BOOT_MARKER` and `INTEGRATION_TEST_CLIENT_ENROLL_MARKER`.
  Without the ISOs only phase 1 runs; with the ISOs and no markers the test fails

**Time limit**: 45 minutes for the whole provisioning test

## Test Infrastructure Components

### OVS Services

`run-integration-tests.sh` automatically:
1. Initialize OVSDB
2. Start ovsdb-server
3. Start ovs-vswitchd
4. Verify services are running
5. Clean up on exit

**Manual Control**:
```bash
# Inside container
/usr/local/bin/entrypoint.sh ovs-start
/usr/local/bin/entrypoint.sh ovs-stop
```

### QEMU VM Management

VMs are created programmatically via `pkg/qemu/`:
```go
config := qemu.DefaultConfig()
config.DiskPath = "/tmp/test.qcow2"
config.DiskSize = "10G"
config.Memory = 2048 // MB
config.CPUs = 2
config.TPMSocket = "/tmp/tpm-state/swtpm.sock"

vm, err := qemu.NewVM(config, logger)
if err != nil {
    return err
}
if err := vm.CreateDisk(); err != nil {
    return err
}
if err := vm.Start(ctx, "boot"); err != nil {
    return err
}
defer vm.Stop()
```

### swtpm Management

Software TPM instances are created per VM:
```go
tpm, err := swtpm.NewSWTPM(&swtpm.Config{StateDir: "/tmp/tpm-state"}, nil)
if err != nil {
    return err
}
if err := tpm.Start(ctx); err != nil {
    return err
}
defer tpm.Stop()
// tpm.SocketPath() is the value for qemu.Config.TPMSocket
```

## Docker Compose Multi-Service Testing

For complex scenarios requiring multiple isolated services:

### Service: devcontainer
Primary development and test execution environment
- All tools pre-installed
- OVS auto-started
- Persistent volumes for the Go build cache, OVS and swtpm data

### Service: ovs
Dedicated OVS instance
- Independent OVS database
- Health checks
- Its OVSDB server listens on loopback, so other containers cannot reach it

### Service: qemu
Shell for QEMU work
- 4GB shared memory
- Its own OVS, auto-started
- Starts after `ovs` is healthy

### Services: vbmc-supermicro and vbmc-dell
Virtual BMCs for the BMC tests (`test/integration/bmc/vbmc/`)

**Usage**:
```bash
# Start all services
make devcontainer-compose-up

# Run a suite inside a service
docker exec trusted-platform-devcontainer bash /workspace/build/docker/devcontainer/run-integration-tests.sh sdn
docker exec trusted-platform-qemu bash /workspace/build/docker/devcontainer/run-integration-tests.sh vtpm

# Cleanup
make devcontainer-compose-down
```

## Test Execution Patterns

### Pattern 1: Isolated Test (Recommended)

Each test manages its own resources:
```go
func TestIsolated(t *testing.T) {
    defer cleanupBridge(t, "test-br")
    require.NoError(t, createBridge("test-br"))

    // Test logic
}
```

**Pros**: No test interference, reliable cleanup
**Cons**: Slower (setup/teardown per test)

### Pattern 2: Shared Infrastructure

Tests share common setup:
```go
func TestMain(m *testing.M) {
    setupOVS()
    code := m.Run()
    teardownOVS()
    os.Exit(code)
}
```

**Pros**: Faster (single setup)
**Cons**: Test failures can cascade, state pollution

### Pattern 3: Hierarchical (Used in `network_provisioning_test.go`)

Parent holds the shared state, children test the steps in order:
```go
func TestNetworkProvisioningFlow(t *testing.T) {
    // Shared OVS client and cleanup

    t.Run("CreateProvisioningBridge", func(t *testing.T) { /* ... */ })
    t.Run("CreateProductionBridge", func(t *testing.T) { /* ... */ })
    t.Run("TransitionToProductionNetwork", func(t *testing.T) { /* ... */ })
}
```

**Pros**: Realistic, tests full flow
**Cons**: Failures can be hard to isolate

## Performance Optimization

### Use KVM Acceleration

**Without KVM**: QEMU uses software emulation (10-50x slower)
**With KVM**: Near-native performance

Verify KVM is available:
```bash
ls -la /dev/kvm
# crw-rw---- 1 root kvm ...
```

Add your user to kvm group:
```bash
sudo usermod -a -G kvm $USER
```

### Cache Go Modules

The image carries the Go modules in `/gomodcache` and sets `GOPROXY=off`, so
nothing is downloaded. After a change to `go.mod`, rebuild the image. The compose
stack keeps the build cache in a named volume:
```yaml
volumes:
  - trusted-platform-go-build-cache:/root/.cache/go-build
```

### Parallel Test Execution

The runner uses `-parallel 1`. Independent tests can run in parallel by hand:
```bash
go test -tags "integration $(make -s print-build-tags)" -parallel=4 ./test/integration/sdn/...
```

**Note**: OVS tests often share global state (bridges, ports) so parallelism may cause conflicts. Use unique resource names or run serially.

### Incremental Testing

Test a specific scenario. The suites carry the `integration` build tag, so pass
the tags:
```bash
go test -tags "integration $(make -s print-build-tags)" -run TestSpecificScenario ./test/integration/sdn/...
```

## Debugging Integration Tests

### Interactive Debugging

```bash
# Start container with full capabilities
make devcontainer-shell-full

# OVS is already running. Run tests with verbose output
go test -v -tags "integration $(make -s print-build-tags)" -run TestBridgeCreation ./test/integration/sdn/...

# Inspect OVS state
ovs-vsctl show
ovs-ofctl dump-flows br0
```

### View OVS Logs

```bash
# Inside container
tail -f /var/log/openvswitch/ovs-vswitchd.log
tail -f /var/log/openvswitch/ovsdb-server.log
```

### Attach to Running VM

```bash
# pkg/qemu gives a VM a QMP socket when Config.QMPSocketPath is set;
# for a VM you start by hand:
qemu-system-x86_64 -monitor unix:/tmp/monitor.sock,server,nowait ...

# Connect to the monitor
nc -U /tmp/monitor.sock
```

### Inspect TPM State

```bash
# Read the capabilities of the runner's swtpm through its control socket
swtpm_ioctl --unix /tmp/swtpm/swtpm.sock.ctrl -c

# Its log
tail -f /tmp/swtpm/swtpm.log
```

### Debug Network Connectivity

```bash
# Inside container with OVS running
ip link show
ovs-vsctl show
ovs-ofctl dump-ports br0
ovs-ofctl dump-flows br0
```

The image has no `tcpdump`.

## Common Issues

### Issue: OVS fails to start

**Symptom**: Tests fail with "cannot connect to OVSDB"

**Cause**: OVS services not running

**Solution**:
```bash
# Check if services are running
pgrep ovsdb-server
pgrep ovs-vswitchd

# Restart OVS
/usr/local/bin/entrypoint.sh ovs-stop
/usr/local/bin/entrypoint.sh ovs-start
```

### Issue: Tests timeout

**Symptom**: Tests hang indefinitely

**Cause**: Waiting for VM that won't boot, or deadlock

**Solution**:
```bash
# Increase timeout
go test -timeout=30m ...

# Or debug interactively
make devcontainer-shell-full
# Run specific test with verbose output
```

### Issue: "Cannot allocate memory" when starting VM

**Symptom**: QEMU fails to allocate memory for VM

**Cause**: Insufficient shared memory

**Solution**:
```bash
# Increase --shm-size when running container
docker run --shm-size=4g ...
# Or in docker-compose.yml:
#   shm_size: '4gb'
```

### Issue: KVM not available

**Symptom**: `/dev/kvm` permission denied

**Cause**: Device not mounted or permissions issue

**Solution**:
```bash
# Ensure device is mounted
docker run --device /dev/kvm:/dev/kvm ...

# Check host permissions
ls -la /dev/kvm
# Should be accessible to docker user/group
```

### Issue: Tests pass locally but fail in CI

**Symptom**: Integration tests work on developer machine but fail in CI pipeline

**Cause**: CI environment may not have KVM or privileged mode

**Solution**:
```yaml
# CI configuration (GitHub Actions example)
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
    - name: Enable KVM
      run: |
        sudo apt-get install -y qemu-kvm
        sudo chmod 666 /dev/kvm

    - name: Run Tests
      run: make integration-test
```

Without `/dev/kvm` the QEMU suites still run, only slower: QEMU falls back to
software emulation. Do not add a skip guard for a missing device. The runner
prints whether `/dev/kvm` is present. The iso install suite's 20-minute bound
(`vmInstallTimeout`, `test/integration/iso/helpers.go`) assumes KVM, so on a
runner without it that suite times out: give the runner `/dev/kvm` rather
than raising the bound.

## Best Practices

### 1. Clean Resource Names

Use unique names to avoid conflicts:
```go
bridgeName := GenerateUniqueBridgeName("test")
err := createBridge(bridgeName)
```

### 2. Always Cleanup

Use defer for guaranteed cleanup:
```go
func TestExample(t *testing.T) {
    defer cleanupBridge(t, "test-br") // Always cleanup
    require.NoError(t, createBridge("test-br"))

    // Test logic
}
```

### 3. Validate Assumptions

Check prerequisites before testing, and fail when one is missing:
```go
func TestRequiresOVS(t *testing.T) {
    if _, err := exec.LookPath("ovs-vsctl"); err != nil {
        t.Fatalf("ovs-vsctl not found: %v", err)
    }
    // Test with OVS
}
```

### 4. Use Table-Driven Tests

For multiple scenarios:
```go
func TestNetworkStates(t *testing.T) {
    tests := []struct {
        name  string
        state string
        flows []FlowRule
    }{
        {"Provisioning", "prov", provFlows},
        {"Production", "prod", prodFlows},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            // Test each scenario
        })
    }
}
```

### 5. Comprehensive Error Messages

Provide context in failures:
```go
assert.NotNil(t, result, "Expected VM to boot successfully, but got nil. Check QEMU logs at %s", logPath)
```

## Metrics and Monitoring

### Test Coverage

```bash
# Run with coverage
go test -tags "integration $(make -s print-build-tags)" -cover ./test/integration/sdn/...

# Generate HTML report
go test -tags "integration $(make -s print-build-tags)" -coverprofile=/tmp/coverage.out ./test/integration/sdn/...
go tool cover -html=/tmp/coverage.out
```

### Test Duration

```bash
# Show test durations
go test -v -tags "integration $(make -s print-build-tags)" ./test/integration/sdn/... 2>&1 | grep -E "PASS|FAIL"
```

### Resource Usage

```bash
# Monitor container resources (make names it go-trusted-platform-<key>-test)
docker stats go-trusted-platform-sdn-test

# Inside container, monitor OVS
ovs-appctl memory/show
ovs-appctl coverage/show
```

## Contributing Tests

When adding new integration tests:

1. Place in appropriate directory (`sdn/`, `vtpm/`, etc.)
2. Add a `TARGET_PACKAGES` key in `run-integration-tests.sh` (and a
   `TARGET_NO_DAEMON` entry if the suite must not share `platformd`, a
   `TARGET_ENV` entry if it reads a variable the runner must set)
3. Add an `integration-test-<key>` target that calls `run-integration-suite`
4. Add the key to the runner's `ALL_TARGETS` and to exactly one entry of
   `INTEGRATION_LEGS`. If the suite cannot run in the devcontainer, record the
   key in `OUTSIDE_LEGS` instead and say why in the comment there
5. Document in this file and in `docs/test/integration.md`
6. Ensure cleanup is robust

## References

- OVS Documentation: http://www.openvswitch.org/support/dist-docs/
- QEMU Documentation: https://www.qemu.org/documentation/
- swtpm Documentation: https://github.com/stefanberger/swtpm
- Go Testing: https://pkg.go.dev/testing
