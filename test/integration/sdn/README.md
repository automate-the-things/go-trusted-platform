# SDN Integration Tests

Docker-based integration tests for the Software-Defined Networking (SDN) components of go-trusted-platform.

## Overview

These tests verify the OVS (Open vSwitch) integration including:
- OVSDB client connectivity and operations
- Bridge creation, configuration, and deletion
- Port management (standard, TAP, internal, patch, bond)
- TAP device creation and network interface operations
- OpenFlow rule management and flow tables
- Pure Go ARP table reader and lookup

## Architecture

The tests run in a privileged Docker container with:
- Open vSwitch (ovs-vswitchd and ovsdb-server)
- Go toolchain for running tests
- Network capabilities for TAP/TUN device creation
- Access to /dev/net/tun for TAP interfaces
- Access to /proc/net/arp for ARP table operations

## Prerequisites

- Docker with BuildKit support
- Docker Compose (optional, for docker-compose workflow)
- No root/sudo required on host - container runs with necessary capabilities

## Running Tests

### Using Make (Recommended)

Run all SDN integration tests:
```bash
make integration-test-sdn
```

It builds the shared devcontainer image (`make build-devcontainer`) and runs
the suite through `run-integration-tests.sh sdn`, which starts OVS, swtpm and
platformd first.

Open a shell in the devcontainer for SDN debugging:
```bash
make integration-test-sdn-shell
```

Remove the devcontainer image:
```bash
make devcontainer-clean
```

### Using Docker Compose

The compose file runs the devcontainer image `make build-devcontainer` builds
and derives the build tags from `make print-build-tags` (set `BUILD_TAGS` to
override):
```bash
make build-devcontainer
cd test/integration/sdn
docker compose up
docker compose down -v
```

The compose file starts OVS but not platformd. Use `make integration-test-sdn`
for the tests that call platformd.

### Manual Docker Commands

Run ARP tests only, from the repository root:
```bash
docker run --rm --privileged \
  --device /dev/net/tun:/dev/net/tun \
  -e AUTO_START_OVS=true \
  -v $(pwd):/workspace \
  -w /workspace/test/integration/sdn \
  trusted-platform-dev:latest \
  go test -v -timeout 5m -tags "integration $(make -s print-build-tags)" -run TestNativeARP
```

## Test Categories

### OVSDB Tests (`ovsdb_test.go`)
- Client connection and authentication
- Database operations (CRUD)
- Transaction support
- Reconnection handling
- Error handling

### Bridge Tests (`bridge_test.go`)
- Bridge creation and deletion
- Bridge configuration (STP, RSTP, fail mode)
- External IDs and metadata
- Multiple bridge management
- Bridge listing and querying

### Port Tests (`port_test.go`)
- Port creation and deletion
- Port configuration (VLAN tags, trunks)
- External IDs
- Multiple ports per bridge
- Link aggregation (bonding)

### TAP Device Tests (`tap_test.go`)
- TAP device creation
- Interface configuration (IP, MTU, state)
- Internal ports with IP assignment
- Virtual Ethernet (VETH) pairs
- Patch ports for bridge interconnection

### Flow Tests (`flow_test.go`)
- OpenFlow rule creation and deletion
- Flow matching criteria (IP, TCP, MAC, VLAN, ARP)
- Flow actions (output, flood, modify, resubmit)
- Multiple flow tables
- Flow priority ordering
- Flow statistics

### ARP Native Tests (`arp_native_test.go`)
- Reading /proc/net/arp table
- Retrieving all ARP entries
- MAC address lookup by IP
- IP address lookup by MAC (reverse lookup)
- Dynamic ARP entry creation via ping
- Localhost handling
- Error handling (invalid IP, invalid MAC, not found)
- Convenience function testing

### Other Tests

| Files | What they test |
| --- | --- |
| `multiprotocol_test.go`, `overlay_multiprotocol_test.go`, `ipam_test.go` | SDN, overlay and address pool operations through platformd's transports |
| `network_provisioning_test.go`, `policy_engine_integration_test.go`, `bridge_port_management_test.go`, `openflow_rules_test.go` | [Network phases](#network-phase-tests) |
| `openflow_native_test.go`, `flow_batch_test.go` | The Go OpenFlow client |
| `gateway_*_test.go`, `ct_firewall_test.go`, `nat_dual_uplink_test.go`, `group_lb_test.go`, `service_vip_test.go` | Gateway pipeline, firewall, NAT and load balancing |
| `overlay_nd_test.go`, `overlay_relaunch_test.go`, `tunnel_netns_test.go` | Overlay and tunnels |
| `bgp_graceful_restart_test.go`, `anycast_origination_test.go`, `fhrp_netns_test.go` | Routing and gateway failover |
| `zone_test.go`, `workload_policy_test.go`, `hostfw_netns_test.go` | Zones, workload policy and the host firewall |
| `nat64_jool_test.go`, `nat64_datapath_test.go` | NAT64; built only with the `nat64vm` tag |

Subdirectories:
- `mock_bgp/`: a BGP peer for tests; its own tests run with
  `make integration-test-sdn`
- `stress/`: load generators, run with `make integration-test-sdn-stress`
- `topology/`: multi-node suite, run on the host with
  `make integration-test-sdn-topology`; needs `docker-compose`

### Network Phase Tests

These tests cover the network phases a device passes through. They drive a
real Open vSwitch and enroll no device.

| File | What it tests |
| --- | --- |
| `network_provisioning_test.go` | A port moves from the provisioning bridge to the production bridge, then to quarantine; a device profile becomes network configuration and OpenFlow entries |
| `policy_engine_integration_test.go` | The policy engine installs and removes flows as a port changes state (Provisioning, Enrolled, Authorized, Quarantined, Blocked); authentication with a certificate, with a mock in place of the policy extractor |
| `bridge_port_management_test.go` | Bridge and port lifecycle, port state, VLAN tags and trunks |
| `openflow_rules_test.go` | The rules of each phase, ACL to OpenFlow translation, flow changes and removal, VLAN flows |

The test device profile and the rules of `openflow_rules_test.go` use these
phases:

| Phase | VLAN | Allowed traffic |
| --- | --- | --- |
| Provisioning | 100 | DHCP, DNS, HTTPS for enrollment and ARP; the rest is dropped |
| Production | 200 | All traffic; the profile names HTTP, HTTPS, and SSH to the production subnet |
| Quarantine | 999 | None |

The state transitions of the policy engine are also tested in memory, in
`pkg/sdn/policy/state_transition_test.go`.

## OVS on the Host

`run-tests.sh` manages an Open vSwitch on the host. It needs the
`openvswitch-switch` package and sudo:
```bash
cd test/integration/sdn
./run-tests.sh setup
./run-tests.sh status
./run-tests.sh cleanup    # delete leftover test bridges
./run-tests.sh teardown
```

`cleanup` deletes every bridge whose name contains `test`, `prov` or `prod`.
`teardown` deletes every bridge whose name starts with `br-` and stops every
`ovs-vswitchd` and `ovsdb-server` process on the host.

The commands `test` (the default), `provision`, `policy`, `bridge` and
`flows` start OVS and call `go test` without the `integration` tag. Every test
file here carries that tag, so they run no test. Use
`make integration-test-sdn`.

## Container Details

### Privileged Mode
Tests require privileged mode for:
- Creating network interfaces
- Managing TAP/TUN devices
- Kernel module loading (tun)
- Network namespace operations
- Reading /proc/net/arp

### Exposed Ports
- 6640: OVSDB TCP port (for external clients)

### Volumes
- `/workspace`: Project source code
- `/var/run/openvswitch`: OVS runtime state
- `/var/log/openvswitch`: OVS logs

### Environment Variables
- `CGO_ENABLED=1`: Enable CGO for Go builds
- `GOCACHE=/tmp/go-cache`: Go build cache location
- `GOPATH=/go`: Go workspace

## Troubleshooting

The `docker exec` commands below use the OVS container of the compose file,
`go-trusted-platform-sdn-ovs`. It keeps running after the test container has
ended.

### OVS Not Starting

Check OVS logs:
```bash
docker exec go-trusted-platform-sdn-ovs cat /var/log/openvswitch/ovsdb-server.log
docker exec go-trusted-platform-sdn-ovs cat /var/log/openvswitch/ovs-vswitchd.log
```

Verify OVS is running:
```bash
docker exec go-trusted-platform-sdn-ovs ovs-vsctl show
```

### TAP Device Creation Fails

Ensure container is running in privileged mode:
```bash
docker inspect go-trusted-platform-sdn-ovs | grep Privileged
```

Check /dev/net/tun is available:
```bash
docker exec go-trusted-platform-sdn-ovs ls -la /dev/net/tun
```

### ARP Table Not Accessible

Verify /proc/net/arp exists:
```bash
docker exec go-trusted-platform-sdn-ovs cat /proc/net/arp
```

Check network interfaces are up:
```bash
docker exec go-trusted-platform-sdn-ovs ip link show
```

Test connectivity to gateway:
```bash
docker exec go-trusted-platform-sdn-ovs ping -c 1 $(ip route show default | awk '{print $3}')
```

### Test Timeouts

`make integration-test-sdn` allows 15 minutes and the compose file 10. For a
longer run, start the tests yourself in the devcontainer. Without the
`integration` tag no test is built:
```bash
go test -v -timeout 30m -tags "integration $(make -s -C /workspace print-build-tags)" .
```

### Connection Refused (OVSDB)

Verify OVSDB is listening:
```bash
docker exec go-trusted-platform-sdn-ovs ss -tln | grep 6640
```

Check OVSDB socket:
```bash
docker exec go-trusted-platform-sdn-ovs ls -la /var/run/openvswitch/db.sock
```

## Development

### Adding New Tests

1. Create a new `*_test.go` file in this directory
2. Import required packages
3. Use the helper functions from existing tests
4. Follow the test naming convention: `Test<Feature><Action>`
5. Always clean up resources in `defer` statements

### Test Patterns

```go
func TestFeature(t *testing.T) {
    bridgeName := "test-br-feature"
    defer cleanupBridge(t, bridgeName)

    // Create bridge
    err := createBridge(bridgeName)
    require.NoError(t, err)

    // Test logic here

    // Assertions
    assert.True(t, condition, "message")
}
```

### Helper Functions

Available helper functions:
- `createBridge(name)`: Create OVS bridge
- `deleteBridge(name)`: Delete OVS bridge
- `bridgeExists(name)`: Check if bridge exists
- `addPort(bridge, port)`: Add port to bridge
- `deletePort(bridge, port)`: Remove port from bridge
- `addFlow(bridge, flow)`: Add OpenFlow rule
- `deleteFlow(bridge, match)`: Remove OpenFlow rule

ARP test helpers:
- `setupTestGateway(t)`: Create a test-owned gateway (a namespace behind a veth pair) and return its IP
- `pingHost(t, host)`: Ping a host to populate ARP cache

## Performance Considerations

- Most tests run sequentially to avoid resource conflicts; the zone tests and
  some overlay tests call `t.Parallel()`
- Tests create their own bridges. Some use fixed names, such as `br-prov` and
  `br-prod`, so do not run two copies of the suite on one OVS
- Cleanup happens in defer statements to prevent resource leaks
- Timeouts are set to prevent hanging tests
- Use `t.Parallel()` cautiously - network operations may conflict
- ARP lookups read /proc/net/arp synchronously

## Security Notes

- Tests run in privileged containers - use only in trusted environments
- Never run on production systems
- Container has full network access
- TAP devices can affect host networking if misconfigured
- ARP table access reveals network topology information

## Not Covered

- OVN (Open Virtual Network)
- Traffic through a DPDK datapath
