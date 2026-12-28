# SDN/OVS Integration Tests

This page describes the tests of the network phases a device passes through: provisioning, production and quarantine. They drive a real Open vSwitch and enroll no device. The [README](README.md) lists the other tests of this directory.

## Test Coverage

### 1. Network Provisioning Flow Tests (`network_provisioning_test.go`)

Tests the complete end-to-end network provisioning flow:

- **Bridge Creation**: Creates provisioning and production bridges
- **Port Management**: Creates ports with VLAN tagging
- **Network Phase Transitions**: Tests device lifecycle transitions through network phases
- **Device Profile Translation**: Converts device profiles to network configurations
- **VLAN Assignment**: Verifies VLAN changes during phase transitions
- **ACL Application**: Translates ACL rules to OpenFlow entries

**Key Test Cases**:
- `TestNetworkProvisioningFlow`: Moves a port from the provisioning bridge to the production bridge, then to quarantine
- `TestDeviceProfileToNetworkConfig`: Device profile to network config translation; its subtest `ApplyACLRulesAsOpenFlowEntries` converts ACLs to OpenFlow rules

### 2. Policy Engine Integration Tests (`policy_engine_integration_test.go`)

Tests the policy engine with real OVS backend:

- **State Machine**: Tests port state transitions with real flows
- **Flow Installation**: Verifies OpenFlow rules are installed when policies are applied
- **Flow Removal**: Tests flow cleanup on policy removal
- **Certificate-Based Authentication**: Tests cert-based network authorization
- **Policy Lifecycle**: Tests complete policy application and removal

**Key Test Cases**:
- `TestPolicyEngineIntegration`: Full policy engine workflow
- `TestPolicyEngineWithCertificate`: Certificate-based authentication flow
- Tests the state transitions Provisioning → Enrolled → Authorized, and the Quarantined and Blocked states
- Verifies flows are installed/removed correctly

### 3. Bridge and Port Management Tests (`bridge_port_management_test.go`)

Tests OVS bridge and port operations:

- **Bridge Operations**: Create, configure, list, and delete bridges
- **Port Operations**: Add, configure, list, and delete ports
- **VLAN Configuration**: Set and modify VLAN tags on ports
- **Port State Management**: Control port up/down states
- **Trunk VLAN Configuration**: Configure trunk ports with multiple VLANs

**Key Test Cases**:
- `TestBridgeManagement`: Complete bridge lifecycle
- `TestPortManagement`: Complete port lifecycle
- `TestPortStateManagement`: Port state transitions
- `TestVLANConfiguration`: VLAN configuration scenarios

### 4. OpenFlow Rules Tests (`openflow_rules_test.go`)

Tests OpenFlow rule installation for different network phases:

- **Provisioning Phase Rules**: Limited network access (DHCP, DNS, enrollment)
- **Production Phase Rules**: Full network access with ACLs
- **Quarantine Phase Rules**: Isolated/restricted network access
- **ACL Translation**: Convert ACL configs to OpenFlow rules
- **Flow Modification**: Update and remove flows

**Key Test Cases**:
- `TestOpenFlowRulesForNetworkPhases`: Rules for each network phase
- `TestACLToOpenFlowTranslation`: ACL to OpenFlow conversion
- `TestFlowModificationAndRemoval`: Flow lifecycle management
- `TestVLANFlowManipulation`: VLAN-related flow operations

The policy engine's port state-transition tests run in memory and live in
the unit suite, `pkg/sdn/policy/state_transition_test.go`.

## Network Phases

The tests verify three distinct network phases:

### Provisioning Phase
- **VLAN**: 100 (test profile)
- **Purpose**: Initial enrollment and device registration
- **Network Access**: Restricted to essential services
  - DHCP (UDP 67/68)
  - DNS (UDP 53)
  - HTTPS enrollment (TCP 443)
  - ARP
  - All other traffic dropped

### Production Phase
- **VLAN**: 200 (test profile)
- **Purpose**: Normal operational network access
- **Network Access**: Full network access with ACLs
  - HTTP (TCP 80)
  - HTTPS (TCP 443)
  - SSH (TCP 22) - restricted to production subnet
  - DNS (UDP 53)
  - ICMP
  - Default allow policy

### Quarantine Phase
- **VLAN**: 999 (test profile)
- **Purpose**: Isolated network for policy violations
- **Network Access**: Completely restricted
  - All traffic dropped

## Running the Tests

### Run the Suite

```bash
make integration-test-sdn
```

This needs Docker. It builds the devcontainer image, starts OVS, swtpm and
platformd in it, and runs every test of this directory.

### Run Specific Tests

From the repository root, after `make build-devcontainer`:

```bash
docker run --rm --privileged \
  --device /dev/net/tun:/dev/net/tun \
  -e AUTO_START_OVS=true \
  -v $(pwd):/workspace \
  -w /workspace/test/integration/sdn \
  trusted-platform-dev:latest \
  go test -v -timeout 10m -tags "integration $(make -s print-build-tags)" -run TestPolicyEngine .
```

Every test file here carries the `integration` build tag. `go test` without
that tag runs none of them.

### Manual OVS Setup

`run-tests.sh` manages an OVS on the host. It needs Open vSwitch
(`openvswitch-switch` on Debian/Ubuntu) and sudo:

```bash
cd test/integration/sdn

# Setup OVS environment
./run-tests.sh setup

# Check status
./run-tests.sh status

# Clean up leftover test bridges
./run-tests.sh cleanup

# Teardown when done
./run-tests.sh teardown
```

`teardown` stops every `ovs-vswitchd` and `ovsdb-server` process on the host
and deletes every bridge whose name starts with `br-`.

The script also has the commands `test` (the default), `provision`, `policy`,
`bridge` and `flows`. They call `go test` without the `integration` tag, so
they run no test today. They still start OVS.

## Test Architecture

### OVS Client Integration

Tests use real OVS client connecting to:
- OVSDB socket: `/var/run/openvswitch/db.sock`
- OpenFlow sockets: `/var/run/openvswitch/<bridge>.mgmt`

### Flow Controller Implementation

`OVSFlowController` provides real OpenFlow rule management:
- Installs flows via native OpenFlow protocol
- Deletes flows by match criteria
- Lists installed flows
- Uses OpenFlow 1.3 for full feature support

### Mock Components

`TestPolicyEngineWithCertificate` uses one mock:
- `MockPolicyExtractor`: returns a fixed policy instead of reading it from the certificate

## Device Profile Structure

Tests use realistic device profiles:

```go
DeviceProfile{
    Networks: map[string]*NetworkPhaseConfig{
        DefaultEnrollmentNetwork: {
            VLAN: 100,
            ACLs: []ACLConfig{
                // DHCP, DNS, HTTPS enrollment only
            },
        },
        DefaultPostEnrollmentNetwork: {
            VLAN: 200,
            DHCPPool: &DHCPPoolConfig{...},
            ACLs: []ACLConfig{
                // HTTP, HTTPS, SSH, then allow the rest
            },
        },
        DefaultFailureNetwork: {
            VLAN: 999,
            ACLs: []ACLConfig{
                // Drop all traffic
            },
        },
    },
}
```

## Integration Test Requirements

These are **integration tests** that:

1. **Modify system state**: Create/delete OVS bridges and flows
2. **Require OVS services**: ovsdb-server and ovs-vswitchd must be running
3. **Need elevated privileges**: Many OVS operations require root/sudo
4. **Are not isolated**: Tests interact with real OVS infrastructure

**Best Practice**: Run in devcontainer or dedicated test environment

## Troubleshooting

### OVS Not Starting

```bash
# Check if services are running
pgrep ovsdb-server
pgrep ovs-vswitchd

# Check logs
tail -f /var/log/openvswitch/ovsdb-server.log
tail -f /var/log/openvswitch/ovs-vswitchd.log

# Restart manually
./run-tests.sh teardown
./run-tests.sh setup
```

### Permission Denied

```bash
# Ensure socket has correct permissions
sudo chmod 666 /var/run/openvswitch/db.sock
```

### Leftover Test Bridges

```bash
# Clean up test bridges
./run-tests.sh cleanup

# Or manually
sudo ovs-vsctl list-br | grep -E 'test|prov|prod' | xargs -I {} sudo ovs-vsctl del-br {}
```

### Test Timeouts

`make integration-test-sdn` stops after 15 minutes. To give one test more
time, use the command of [Run Specific Tests](#run-specific-tests) with a
higher `-timeout`.

## Contributing

When adding new tests:

1. Follow existing test patterns (setup, test, cleanup)
2. Use descriptive test names with proper prefixes
3. Clean up resources in defer statements
4. Use testify require/assert for assertions
5. Add timeout contexts to prevent hanging tests
6. Document complex test scenarios
7. Ensure tests are idempotent

## References

- [OVS Documentation](http://www.openvswitch.org/support/dist-docs/)
- [OpenFlow 1.3 Specification](https://www.opennetworking.org/software-defined-standards/specifications/)
- [Device Provisioning Flow](../../../docs/sdn/provisioning.md)
- [SDN Engineering](../../../docs/sdn/engineering.md)
