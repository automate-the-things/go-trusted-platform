# pkg/compute

One interface, `ComputeOrchestrator`, for virtual machines and containers. The
default build has the local QEMU/KVM and Podman backends; the cloud providers
need their build tags.

- [Engineering contract](../../docs/compute/engineering.md): package layout,
  configuration, invariants, tests, GPU assignment and the QEMU package
- [Architecture](../../docs/compute/architecture.md): the design and the
  instance states
- [API](../../docs/compute/api.md), [CLI](../../docs/compute/cli.md) and
  [user guide](../../docs/compute/user.md)

Run the unit tests with `make test-compute`.
