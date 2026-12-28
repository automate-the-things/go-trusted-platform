# DevContainer Quick Start Guide

## TL;DR

```bash
# Build container
make build-devcontainer

# Verify everything works
make devcontainer-verify

# Start interactive shell with full capabilities
make devcontainer-shell-full

# Run SDN integration tests
make integration-test-sdn-full

# Run E2E tests with QEMU
make integration-test-e2e

# Run all integration tests
make integration-test
```

## Common Tasks

### Development

```bash
# Basic shell for development
make devcontainer-shell

# Shell with OVS pre-started for network testing
make devcontainer-shell-full

# Shell with /dev/net/tun, OVS not started
make integration-test-sdn-shell

# Show help
make devcontainer-help
```

### Testing

```bash
# Unit tests (no container needed)
make test

# SDN/OVS tests
make integration-test-sdn              # Through the suite runner, with swtpm and platformd
make integration-test-sdn-full         # OVS only, stress tests included
make integration-test-device-profile   # Device profile transitions

# vTPM tests
make integration-test-vtpm

# E2E tests
make integration-test-e2e

# All integration tests
make integration-test
```

### Docker Compose

```bash
# Start full environment
make devcontainer-compose-up

# Connect to shell
make devcontainer-compose-shell

# Run tests in compose environment
make integration-test-compose-full

# View logs
make devcontainer-compose-logs

# Stop everything
make devcontainer-compose-down
```

### Cleanup

```bash
# Remove dev container image
make devcontainer-clean

# Remove the compose containers, networks and volumes
make devcontainer-compose-down
```

## Requirements

### Host Requirements

- Docker with privileged container support
- `/dev/net/tun` for networking tests
- `/dev/kvm` for hardware-accelerated VMs (optional but recommended)
- Memory for the suites: the suite runner's containers are limited to 16GB;
  set `IT_MEMORY` to change the limit
- At least 20GB disk space for container images and volumes

### Kernel Modules

The following kernel modules should be available on the host:
- `tun` (TUN/TAP networking)
- `kvm` / `kvm_intel` / `kvm_amd` (KVM acceleration)
- `openvswitch` (optional, userspace OVS works without it)

Check availability:
```bash
lsmod | grep -E "tun|kvm|openvswitch"
```

## Troubleshooting

### Container Build Fails

```bash
# Clean everything and rebuild
make devcontainer-clean
docker system prune -f
make build-devcontainer
```

### OVS Fails to Start

```bash
# Check if running as privileged
docker run --rm --privileged \
  trusted-platform-dev:latest \
  bash -c "modprobe tun && echo OK"

# Manually start OVS and stay in a shell
docker run --rm -it --privileged \
  --device /dev/net/tun \
  trusted-platform-dev:latest \
  ovs-shell
```

### Tests Timeout

```bash
# Increase test timeout
go test -timeout=30m ...

# Or run with verbose output
go test -v -timeout=30m ...
```

### Out of Disk Space

```bash
# Clean Docker cache
docker system prune -a
docker volume prune

# Remove the compose stack's Go build cache (stop the stack first)
docker volume rm devcontainer_trusted-platform-go-build-cache
```

## What Gets Tested

### Unit Tests (`make test`)
- The packages under `pkg/`, `cmd/` and `internal/`
- No container required

### Integration Tests SDN (`make integration-test-sdn-full`)
- OVS bridge creation and management
- Network interface manipulation
- OpenFlow rule installation
- ARP handling
- TAP device integration
- Network policy enforcement
- Device profile state transitions

### Integration Tests vTPM (`make integration-test-vtpm`)
- Software TPM start, stop and PCR banks
- QEMU VM boot with vTPM
- vTPM bundles and templates through the CLI and every API
- Seal and unseal, PCR read and extend, quotes

### Integration Tests E2E (`make integration-test-e2e`)
Without `INTEGRATION_TEST_SERVER_ISO` and `INTEGRATION_TEST_CLIENT_ISO` the suite
checks the infrastructure only. With them, and with
`INTEGRATION_TEST_SERVER_BOOT_MARKER` and `INTEGRATION_TEST_CLIENT_ENROLL_MARKER`,
it covers:
- Full provisioning-to-production workflow
- VM creation with QEMU
- Network transitions (provisioning -> production)
- OVS flow rule updates
- Device enrollment and attestation
- Certificate issuance via ACME

## Performance Tips

### Use KVM Acceleration

Ensure `/dev/kvm` is available and mounted:
```bash
ls -la /dev/kvm
# Should show: crw-rw---- 1 root kvm ...

# Make sure your user is in the kvm group
sudo usermod -a -G kvm $USER
```

### Cache Go Modules

The image carries the Go modules in `/gomodcache`, so nothing is downloaded.
Rebuild the image after a change to `go.mod`.

Docker compose keeps the Go build cache in a named volume. If you run containers
manually, mount a volume on the image's build cache directory:

```bash
docker run --rm -it \
  -v go-build-cache:/gocache \
  trusted-platform-dev:latest
```

### Parallel Testing

```bash
# Run tests in parallel (if they're independent)
go test -parallel=4 ./...
```

### Incremental Builds

The devcontainer uses a multi-stage build, and Docker reuses the layers that did
not change. Build through `make`: it passes the Go base image and the build
secret, which a plain `docker build` lacks.
```bash
make build-devcontainer
```

## Integration with IDEs

### VS Code

The repository has no `devcontainer.json`. Attach to a running container:

1. Install the "Dev Containers" extension
2. Open command palette: "Dev Containers: Attach to Running Container"
3. Select the `trusted-platform-devcontainer` container (`make devcontainer-compose-up`)

### JetBrains GoLand

1. Preferences -> Build, Execution, Deployment -> Docker
2. Add Docker server
3. Create run configuration with Docker container

## CI/CD Integration

### GitHub Actions

```yaml
name: Integration Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest

    steps:
    - uses: actions/checkout@v3

    # Builds its own image; make build-devcontainer is not needed first
    - name: Run Integration Tests
      run: make integration-test
```

### GitLab CI

```yaml
integration-tests:
  image: docker:latest
  services:
    - docker:dind
  script:
    - make integration-test
  only:
    - merge_requests
    - main
```

## Next Steps

1. Read the full [README.md](README.md) for detailed documentation
2. Explore the test structure in `test/integration/`
3. Check the Makefile for all available targets: `make help`
4. Review the docker-compose.yml for service configuration

## Support

- Documentation: `docs/`
- Integration tests: `test/integration/`
- Issues: File in main repository
