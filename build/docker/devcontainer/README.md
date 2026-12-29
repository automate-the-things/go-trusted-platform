# Development Container - Enhanced SDN/OVS/QEMU Integration Testing

This development container provides a complete environment for integration testing with full SDN, OVS, and QEMU capabilities.

## Features

- **Go Development**: Go 1.27.5 with all standard tooling
- **TPM Support**: swtpm (software TPM) for TPM 2.0 simulation
- **QEMU/KVM**: Full virtualization support with KVM acceleration
- **Open vSwitch**: Complete SDN/networking stack for integration tests
- **Secure Boot**: UEFI, OVMF, and secure boot tooling
- **ISO Building**: Tools for creating custom bootable ISO images

## Quick Start

### Build the Container

```bash
make build-devcontainer
```

### Verify Installation

```bash
make devcontainer-verify
```

### Interactive Shell

```bash
# Basic shell
make devcontainer-shell

# Shell with full capabilities (OVS auto-started)
make devcontainer-shell-full

# Shell with /dev/net/tun for SDN testing (OVS is not started)
make integration-test-sdn-shell
```

## Integration Testing

### SDN/OVS Tests

```bash
# SDN suite through run-integration-tests.sh (OVS, swtpm and platformd started)
make integration-test-sdn

# Every package under test/integration/sdn, stress tests included
# (OVS started, no swtpm and no platformd)
make integration-test-sdn-full

# Device profile network transition tests
make integration-test-device-profile
```

### vTPM Tests

```bash
# Run vTPM integration tests
make integration-test-vtpm

# Interactive vTPM test shell
make integration-test-vtpm-shell
```

A swtpm that does not start fails `integration-test-vtpm`; every other target
warns and runs on.

### End-to-End Tests

```bash
# E2E tests with QEMU VMs and OVS networking
make integration-test-e2e
```

### All Tests

```bash
# Run every suite of the runner's `all` target. It builds its own image
# (go-trusted-platform-it:local), so make build-devcontainer is not needed first
make integration-test

# Run one suite: <key> is a TARGET_PACKAGES key in run-integration-tests.sh
make integration-test-<key>
```

`docs/test/integration.md` lists the targets and the suites no container runs.

## Docker Compose Environment

For complex multi-service testing scenarios:

```bash
# Start the full compose environment
make devcontainer-compose-up

# Connect to the main devcontainer
make devcontainer-compose-shell

# Run full test suite in compose environment
make integration-test-compose-full

# View logs
make devcontainer-compose-logs

# Stop environment
make devcontainer-compose-down
```

## Manual Docker Usage

### Basic Container

```bash
docker run --rm -it --privileged \
  -v $(pwd):/workspace \
  -w /workspace \
  trusted-platform-dev:latest bash
```

### With OVS and TUN/TAP

```bash
docker run --rm -it --privileged \
  --device /dev/net/tun:/dev/net/tun \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_MODULE \
  -e AUTO_START_OVS=true \
  -v $(pwd):/workspace \
  -w /workspace \
  trusted-platform-dev:latest ovs-shell
```

### With Full Capabilities (KVM + OVS)

```bash
docker run --rm -it --privileged \
  --device /dev/net/tun:/dev/net/tun \
  --device /dev/kvm:/dev/kvm \
  --cap-add=NET_ADMIN \
  --cap-add=SYS_MODULE \
  --cap-add=IPC_LOCK \
  --shm-size=2g \
  -e AUTO_START_OVS=true \
  -v $(pwd):/workspace \
  -w /workspace \
  trusted-platform-dev:latest ovs-shell
```

## Entrypoint Commands

The container entrypoint supports several commands:

- `verify`: Verify all tools and environment
- `ovs-start`: Start OVS services
- `ovs-stop`: Stop OVS services
- `ovs-shell`: Start OVS and drop to shell
- `platformd-start`: Start `platformd`
- `platformd-stop`: Stop `platformd`
- `platformd-shell`: Start OVS and `platformd`, then drop to shell
- `swtpm-start`: Provision a software TPM and start it on `/tmp/swtpm/swtpm.sock`
- `swtpm-stop`: Stop the software TPM
- `integration-shell`: Set up devices, start OVS and `platformd`, then drop to shell
- `bash` / `sh`: Interactive shell (both run `bash`)
- `help`: Show detailed usage information

Any other command runs as given. The start and stop commands return when they
are done. Run them inside a running container; as the command of `docker run`
they end the container. Use a `-shell` command to keep the services up.

### Examples

```bash
# Verify environment
docker run --rm trusted-platform-dev:latest verify

# Start OVS and run tests
docker run --rm --privileged \
  --device /dev/net/tun \
  -e AUTO_START_OVS=true \
  -v $(pwd):/workspace \
  -w /workspace \
  trusted-platform-dev:latest \
  go test -v -tags "integration $(make -s print-build-tags)" ./test/integration/sdn/...
```

## Environment Variables

- `AUTO_START_OVS`: Set to "true" to automatically start OVS on container start
- `AUTO_START_PLATFORMD`: Set to "true" to automatically start `platformd` on container start
- `PLATFORM_REST_PORT`: `platformd` REST port (default: 8443)
- `PLATFORM_GRPC_PORT`: `platformd` gRPC port (default: 10443)
- `PLATFORM_QUIC_PORT`: `platformd` QUIC port (default: 9444)
- `PLATFORM_MCP_PORT`: `platformd` MCP port (default: 9445)
- `PLATFORM_SOCKET_PATH`: `platformd` Unix socket (default: /run/platformd.sock)
- `PLATFORM_BIND_HOST`: Address `platformd` listens on (default: 0.0.0.0)

The compose files also set `QEMU_ENABLE_KVM` and `OVS_MANAGER`. Nothing reads
them: QEMU uses KVM when `/dev/kvm` is usable, and the OVSDB server listens on
`tcp:127.0.0.1:6640`.

## Required Docker Options

For full functionality, the container requires specific Docker options:

### Minimal (Basic Development)

```bash
--privileged
-v $(pwd):/workspace
```

### SDN/Networking Tests

```bash
--privileged
--device /dev/net/tun:/dev/net/tun
--cap-add=NET_ADMIN
--cap-add=SYS_MODULE
-e AUTO_START_OVS=true
```

### Full E2E Tests (QEMU + OVS)

```bash
--privileged
--device /dev/net/tun:/dev/net/tun
--device /dev/kvm:/dev/kvm
--cap-add=NET_ADMIN
--cap-add=SYS_MODULE
--cap-add=IPC_LOCK
--shm-size=2g
-e AUTO_START_OVS=true
```

## Docker Compose Services

The `docker-compose.yml` defines five services:

### 1. devcontainer (Main Development Service)

- Container name `trusted-platform-devcontainer`
- Runs privileged, with OVS auto-started
- Publishes the `platformd` ports 8443, 10443, 9444/udp and 9445
- Persistent volumes for the Go build cache, OVS and swtpm data
- Devices: /dev/net/tun, and the host's /dev/kvm when there is one

### 2. ovs (Dedicated OVS Service)

- Container name `trusted-platform-ovs`
- Runs its own OVS; its OVSDB server listens on the container's loopback only
- Health check runs `ovs-vsctl show`
- Separate persistent volumes

### 3. qemu (Shell for QEMU Work)

- Container name `trusted-platform-qemu`
- Opens a shell with the workspace mounted and OVS auto-started
- Starts after `ovs` is healthy
- 4GB shared memory for VM operations

### 4. vbmc-supermicro and 5. vbmc-dell (Virtual BMCs)

- Stand-ins for a Supermicro and a Dell BMC, for the BMC tests
- Built from `test/integration/bmc/vbmc/`; see the `README.md` there

`compose.yaml` in the same directory is a different file: it holds
the services behind `make integration-test` and `make docker-run`.

### Network

All services are connected to `trusted-platform-net` bridge network (198.18.28.0/24) for inter-service communication.

## Integration Test Structure

Each directory under `test/integration/` holds one suite (`sdn/`, `vtpm/`,
`dns/`, ...). Most `make integration-test-<key>` targets run their suite
through `run-integration-tests.sh` in this container; `sdn-full`,
`sdn-topology` and `diskimage-userspace` do not. The runner:
1. Sets up required services (OVS, swtpm, a shared `platformd`). The keys in
   `TARGET_NO_DAEMON` and the suites that start their own daemon or guest get
   no shared `platformd`
2. Runs the tests with the tags `make -s print-build-tags` gives, plus `integration`
3. Cleans up resources

The `run-tests.sh` scripts beside some suites are older; no target calls them.

## Troubleshooting

### OVS Not Starting

Check if kernel modules are available:

```bash
# Inside container
modprobe openvswitch
modprobe tun
```

If modules can't load, ensure the container is running with `--privileged` and `--cap-add=SYS_MODULE`.

### KVM Not Available

```bash
# Check on host
ls -la /dev/kvm

# Ensure container has device access
docker run --device /dev/kvm:/dev/kvm ...
```

### Permission Denied on /dev/net/tun

Ensure the container is started with the device mounted:

```bash
--device /dev/net/tun:/dev/net/tun
```

### Tests Failing with "Cannot allocate memory"

Increase shared memory size:

```bash
--shm-size=2g
```

For QEMU tests, you may need even more:

```bash
--shm-size=4g
```

## Development Workflow

### 1. Make Code Changes

Edit code in your local workspace. Changes are immediately visible in the container via volume mount.

### 2. Run Tests Locally

```bash
# Quick unit tests
make test

# Specific integration tests
make integration-test-sdn
make integration-test-vtpm
```

### 3. Full Integration Testing

```bash
# All tests
make integration-test

# Or use compose for complex scenarios
make integration-test-compose-full
```

### 4. Interactive Debugging

```bash
# Start shell with full capabilities
make devcontainer-shell-full

# Inside container
go test -v -tags "integration $(make -s print-build-tags)" -run TestSpecificTest ./test/integration/sdn/...
```

## Performance Considerations

### Go Module Caching

The Go modules are part of the image, in `/gomodcache`, and `GOPROXY` is `off`.
After a change to `go.mod`, rebuild the image.

The docker-compose setup keeps the Go build cache in the named volume
`trusted-platform-go-build-cache`. This speeds up later builds and tests.

### Persistent OVS Configuration

OVS configuration is persisted in named volumes:
- `trusted-platform-ovs-db`: OVSDB database
- `trusted-platform-ovs-run`: Runtime data
- `trusted-platform-ovs-log`: Logs

The `ovs` service has its own set, named `trusted-platform-ovs-standalone-*`.
OVS keeps its state across container restarts, until
`make devcontainer-compose-down` removes the volumes.

### KVM Acceleration

When `/dev/kvm` is available, QEMU VMs run with hardware acceleration, providing near-native performance. Without KVM, QEMU uses software emulation (much slower but still functional).

## CI/CD Integration

The devcontainer can be used in CI/CD pipelines:

```yaml
# GitHub Actions example
- name: Run Integration Tests
  run: make integration-test
```

`make integration-test` builds the image it runs in. The single-suite targets
(`make integration-test-<key>`) need `make build-devcontainer` first.

Without KVM the same targets run; QEMU falls back to software emulation.

## Cleanup

```bash
# Remove devcontainer image
make devcontainer-clean

# Remove compose containers, networks and volumes (OVS state, Go build cache)
make devcontainer-compose-down
```

## Advanced Usage

### QEMU

The container carries Debian's `qemu-system-x86_64` and `qemu-system-aarch64`
(with OVMF and AAVMF) for the compute suite's `local-qemu` provider.

### OVS OpenFlow Testing

```bash
# Inside container with OVS running
ovs-vsctl add-br br0
ovs-vsctl add-port br0 veth0 -- set interface veth0 type=internal
ovs-ofctl add-flow br0 priority=100,action=normal
```

### Multiple VM Instances

Use the `qemu` compose service to run several VMs by hand. See `pkg/qemu/` for VM management APIs.

## Support

For issues specific to:
- **OVS/SDN**: See `test/integration/sdn/README.md`
- **QEMU**: See `pkg/qemu/README.md`
- **vTPM**: See the vTPM section of `INTEGRATION_TESTING.md`
- **General container**: File an issue in the main repository

## Version Information

- Base Image: Debian Bookworm
- Go: 1.27.5
- QEMU: Debian Bookworm package
- OVS: Latest from Debian Bookworm repository
- swtpm: Latest from Debian Bookworm repository
