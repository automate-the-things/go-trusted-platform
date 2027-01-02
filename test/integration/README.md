# Integration Tests

End-to-end tests that need real services, devices or VMs. Each directory holds
the suite of one feature. `make integration-test` runs the suites in the
devcontainer, and `make integration-test-<suite>` runs one; the targets are in
the `Makefile`.

## Enrollment between two VMs

`testenv_enrollment_integration_test.go` holds `TestEnrollmentIntegration`: a
server VM and a client VM on an isolated network, where the client enrolls over
ACME with TPM attestation. Run it with:

```bash
make integration-test-testenv-enrollment
```

It has two modes:

- **Framework validation**, the default: sets up the network and boots one VM
  with a software TPM. It skips when the host's iptables filter table is not
  usable.
- **Full enrollment**, when both variables below name an ISO: installs and
  boots the server, fetches its CA bundle, installs and boots the client, waits
  for the enrollment and checks the client's certificate and its TPM
  attestation extensions. The test does not build the ISOs; see
  [ISO building](../../docs/installer/iso-building.md). Put them under the
  repository, which the container mounts at `/workspace`.

```bash
INTEGRATION_TEST_SERVER_ISO=/workspace/<path>/server.iso \
INTEGRATION_TEST_CLIENT_ISO=/workspace/<path>/client.iso \
make integration-test-testenv-enrollment
```

The test needs root and `qemu-system-x86_64`, and fails without them. Each VM
has 4 CPUs, 4 GiB of memory and a 10 GB disk.

### Test network

`pkg/testenv/network.go` sets the default network, `10.99.99.0/28`:

| Host | Address | Interface |
|---|---|---|
| Gateway | `10.99.99.1` | bridge `tp-br` |
| Server | `10.99.99.2` | `tap-tp-server` |
| Client | `10.99.99.3` | `tap-tp-client` |

### Cleanup

The test keeps its files in `test-integration-enrollment/`. After an
interrupted run on the host, remove what is left with:

```bash
sudo make integration-test-testenv-enrollment-clean
```

## Related

- [CA architecture](../../docs/ca/architecture.md)
- [TPM attestation](../../docs/tpm/attestation.md)
