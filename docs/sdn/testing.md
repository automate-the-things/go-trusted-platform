# SDN Testing Strategy

> **Status: REFERENCE** · Last verified: 2026-12-23
> How the SDN packages are tested.

## Overview

Unit tests run in memory with mocks; integration tests run in the devcontainer
against a real OVS.

## Test Layers

| Layer | Location | Dependencies | Run by |
|-------|----------|--------------|--------|
| Unit | `pkg/sdn/*/` | None (mocks) | `make test`; CI's `race` job runs `make test-race` |
| Integration | `test/integration/sdn/` | OVS, swtpm and platformd in the devcontainer | `make integration-test-sdn`; CI's `integration` job |
| Stress | `test/integration/sdn/stress/` | Privileged devcontainer | `make stress-sdn`; CI's `integration` job |
| Benchmark | `pkg/sdn/*/benchmark_test.go` | None | `make bench-sdn` |

`make test` runs every `pkg/sdn/...` package except `pkg/sdn/netlink`, which
`TEST_EXCLUDE` in the Makefile leaves out because it needs root and netlink.
No CI stage runs the netlink tests.

## Unit Tests

### Requirements

- Run in memory, no system modifications
- Test both success and error paths

### Package Layout

Each package keeps its tests beside the code, one `_test.go` file per source
file plus coverage files. The core packages:

| Package | Test files cover |
|---------|------------------|
| `pkg/sdn/arp` | `/proc/net/arp` parsing and lookup (`arp_test.go`), duplicate address detection (`dad_test.go`, `dad_frame_test.go`) |
| `pkg/sdn/openflow` | Client against a mock switch (`client_test.go`, `client_batch_test.go`), message encoding (`messages_test.go`, `protocol_test.go`), groups, meters, conntrack, Nicira extensions, tunnels |
| `pkg/sdn/ovs` | OVSDB client against a mock server (`client_test.go`), bridges, ports, flows and flow grammar, QoS, VXLAN, `ovs-appctl` (`appctl_test.go`), types |
| `pkg/sdn/netlink` | Links and TAP devices, with mock netlink handles (`mock_netlink_test.go`, `tap_mock_test.go`) |
| `pkg/sdn/policy` | Engine, state machine (`state_test.go`), port state transitions across network phases against a recording flow controller (`state_transition_test.go`), certificate extraction, monitor, enrollment hook, quarantine, admission, zone flows |

### Mock Servers

#### Mock OpenFlow Server

`pkg/sdn/openflow/mock_server_test.go` defines `mockOFServer`, a TCP listener
that answers the OpenFlow handshake and records the messages the client sends.

#### Mock OVSDB Server

`pkg/sdn/ovs/mock_server_test.go` defines `mockOVSDBServer`, a JSON-RPC
listener over in-memory `mockDatabase` / `mockTable` contents.

### ARP Test Data

The ARP tests write literal `/proc/net/arp` text to a temp file
(`sampleARPTable` in `pkg/sdn/arp/arp_test.go`):

```
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
```

The policy tests generate their certificates. The gateway packages keep fixtures
in `testdata/` directories beside the tests that read them.

## Integration Tests

### Location

`test/integration/sdn/` holds one package, `sdn`, plus the `stress/`,
`topology/` and `mock_bgp/` sub-packages. Among its files:

| File | Covers |
|------|--------|
| `openflow_native_test.go` | The pure Go OpenFlow client against a real bridge (`TestNativeOpenFlow_*`) |
| `arp_native_test.go` | The pure Go ARP reader against the kernel table (`TestNativeARP_*`) |
| `ovsdb_test.go`, `bridge_test.go`, `port_test.go`, `bridge_port_management_test.go`, `tap_test.go` | OVSDB, bridges, ports, TAP/veth/patch ports |
| `flow_test.go`, `flow_batch_test.go`, `openflow_rules_test.go` | Flow install, removal, priorities, per-phase rules |
| `policy_engine_integration_test.go`, `network_provisioning_test.go` | Policy engine, provisioning |
| `multiprotocol_test.go`, `overlay_multiprotocol_test.go`, `ipam_test.go`, `zone_test.go`, `nat64_surface_test.go`, `perf_cli_test.go` | The SDN, overlay, IPAM, zone, NAT64 and perf surfaces over CLI, REST, gRPC, QUIC, MCP and Unix |
| `gateway_*_test.go`, `ct_firewall_test.go`, `nat_dual_uplink_test.go`, `group_lb_test.go`, `nat64_*_test.go` | The gateway datapath |
| `*_netns_test.go`, `overlay_nd_test.go` | Network-namespace tests: FHRP, host firewall, tunnels, ND suppression |

`run-tests.sh` and `README.md` beside them describe the standalone setup.

### Build Tags

```go
//go:build integration

package sdn
```

### Test Requirements

- Run in the privileged devcontainer, never on the host
- OVS installed and running
- Root permissions for OVS operations
- Veth pairs created through `pkg/testenv` (`NewVeth`, `VethArgs`,
  `VethNetnsArgs`), which give both ends one tx and one rx queue; see
  [Test Veths Have One Queue Per End](../test/integration.md#test-veths-have-one-queue-per-end)

## Makefile Targets

| Target | Runs |
|--------|------|
| `make test` | All unit tests, `pkg/sdn/netlink` excluded |
| `make test-pkg PKG=./pkg/sdn/openflow/` | One package with the derived build tags; add `TESTFLAGS='-run TestFoo -v'` to narrow it |
| `make coverage-sdn` | `./pkg/sdn/...` with a coverage profile and HTML report in the coverage directory |
| `make bench-sdn` | Benchmarks for vxlan, bgp, gateway, ipam, overlay, dhcp and openflow |
| `make bench-sdn-<pkg>` | One of those seven; `make bench-sdn-ipam`, `make bench-sdn-overlay`, `make bench-sdn-dhcp` and `make bench-sdn-bgp` are the IPAM, overlay, DHCP and BGP load profiles |
| `make integration-test-sdn` | `./test/integration/sdn/...` through the shared devcontainer runner (OVS, swtpm, platformd) |
| `make integration-test-sdn-full` | The SDN suite with OVS in a privileged devcontainer |
| `make integration-test-sdn-shell` | An interactive shell in the SDN devcontainer |
| `make integration-test-sdn-stress` | The stress package through the shared devcontainer runner |
| `make stress-sdn` | The stress package in a privileged devcontainer |
| `make stress-sdn-cluster` | Its `TestCluster*` tests only |

There are no per-package `test-sdn-*` targets; use `make test-pkg`. Never
hand-write the `-tags` list: derive it with `make -s print-build-tags`.

## Running Tests

### Unit Tests (Fast, Local)

```bash
# One package
make test-pkg PKG=./pkg/sdn/openflow/

# One test
make test-pkg PKG=./pkg/sdn/openflow/ TESTFLAGS='-run TestClient_AddFlow -v'

# Race detector
make test-pkg PKG=./pkg/sdn/policy/ TESTFLAGS='-race'

# Coverage for all SDN packages
make coverage-sdn
```

### Integration Tests (Container)

```bash
make integration-test-sdn
```

The runner is described in
[docs/test/integration.md](../test/integration.md).

### End-to-End Test

```bash
# Full client-server test with OVS (requires root)
sudo platformctl iso test client-server --use-ovs
```

## Test Conventions

1. **Error Paths** - Test success and error
2. **Typed Errors** - Assert the error type, not its text
3. **Table Tests** - Use table-driven tests for multiple inputs
4. **Cleanup** - Always clean up resources in defer or t.Cleanup
5. **Parallel** - Mark independent tests with t.Parallel()
6. **Naming** - TestFunctionName_Scenario for clarity

## CI

The jobs are in `.github/workflows/ci.yml`.

- **`race`** runs `make test-race` in four shards (`SHARD=n SHARDS=4`), and its
  first shard also runs `make test-noopa`. No job runs `make test`. The job is
  skipped on a draft and on a docs-only PR (every changed file is markdown or
  under `docs/`).
- **`integration`** runs the suite `make integration-test` runs, split into
  seven parallel legs (`make integration-test-leg`; `INTEGRATION_LEGS` in
  `build/docker/devcontainer/run-integration-tests.sh`). `sdn` is in leg 5 and
  `sdn-stress` in leg 7. The job runs on a push to main, in the merge queue, on
  `workflow_dispatch`, on the weekly schedule, and on a PR labelled `ci:full`
  whose diff touches the integration paths, which include `pkg/sdn`.

A failed leaf test fails the `integration` job unless
`.github/foreign-failures.tsv` lists it (see
[docs/test/integration.md](../test/integration.md)). A PR without the label does
not run the job, so run `make integration-test-sdn` before merging an SDN change.

## Performance Testing

### Benchmarks

Benchmark suites live alongside each package (e.g.
`pkg/sdn/openflow/benchmark_test.go` for OpenFlow message
marshal/unmarshal, `pkg/sdn/dhcp/benchmark_test.go` for DHCP). Run them
with `make bench-sdn`, or one package with `make bench-sdn-openflow`.

For live datapath measurements on a running gateway use
`platformctl sdn gateway perf` (see
[gateway/user.md — Measuring the datapath](../gateway/user.md#measuring-the-datapath)).
