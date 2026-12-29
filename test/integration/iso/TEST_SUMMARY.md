# ISO-SDN-Device Profile Integration Tests

## Overview

This document summarizes the tests of the ISO builder and of the path from device profile network configuration to network config files and SDN policy.

## Test Files

### 1. Device profile network checks (unit suite)

These checks need no live service. Profile-to-policy conversion is
`TestSDNEnrollmentHook_BuildPortPolicy_CarriesACLFields` in
`pkg/sdn/policy/enrollment_hook_test.go`; role, auth-method and ACL
validity are `TestDeviceRole_IsValid`, `TestAuthMethod_IsValid` and
`TestACLConfig_IsValid` in `pkg/device/entities/profile_test.go`.

### 1a. ISO runner and GRUB detector (unit suite)

`runner.go` (`CLIAdapter`, `runCommand`, `runCommandWithTimeout` and their
error types) and `grub_detector.go` carry no build tag. Their tests,
`runner_test.go` and `grub_detector_test.go`, need no daemon and run in
`make test` through the Makefile's `TEST_UNIT_PKGS`. Every other Go file in
the directory carries the `integration` tag.

### 1b. ISO integration suite (`integration` tag)

- `multiprotocol_test.go`:
  - `TestISOMultiProtocol` drives the profile, download, extract, customize,
    build and create commands through the CLI. No other transport is tested.
  - `TestISOVMTests` installs and boots an ISO in a virtual machine.
    `make integration-test-iso` skips it; `make integration-test-iso-vm`
    runs only it.
  - `TestISOErrorHandling` covers a create timeout and an invalid mirror.
  - The `TestEnsureBuiltISO_*`, `TestRequireOfflineRepository_*` and
    `TestSeededISOKeptDetectsReplacement` tests check the suite's own helpers.
- `cli_adapter_create_test.go`: the arguments of the create command and the
  static installer check.
- `apk_cache_test.go`: the package cache that the suite keeps between runs.
- `shared_iso_test.go`: the shared ISO and its fallback mirror.

### 2. SDN port state transitions (unit suite)

The state-transition tests drive the policy engine against an in-memory
flow controller and touch no OVS. They are unit tests in
`pkg/sdn/policy/state_transition_test.go`
(`TestProvisioningToEnrolledTransition` through
`TestE2EPhaseSequence_ProvisioningHoldsUntilEnrolled`) and run in
`make test`.

### 3. `/pkg/iso/network_config_integration_test.go`

Tests network configuration generation and embedding in ISO:

#### Test: TestNetworkConfigGenerationFromDeviceProfile
- **Purpose**: Verifies network config generation from device profiles
- **Coverage**:
  - Provisioning network configuration generation
  - Admitted network configuration generation
  - YAML serialization

#### Test: TestNetworkConfigEmbeddingInISO
- **Purpose**: Verifies that generated network configs survive a write to an
  overlay directory. The test writes the files itself and builds no ISO.
- **Coverage**:
  - Provisioning config (`etc/platformd/network/provisioning.yaml`)
  - Admitted config (`etc/platformd/network/admitted.yaml`)
  - File persistence and readback

#### Test: TestVLANExtractionFromProfile
- **Purpose**: Verifies VLAN IDs can be extracted from profiles
- **Coverage**:
  - All networks configured
  - Partial network configuration

#### Test: TestACLExtractionFromProfile
- **Purpose**: Verifies ACL rules can be extracted from profiles
- **Coverage**:
  - Allow rules (HTTPS, DNS)
  - Deny rules (SSH from specific subnet)
  - ACL validation

#### Test: TestNetworkConfigWithDHCP
- **Purpose**: Verifies DHCP configuration generation
- **Coverage**:
  - DHCP pool configuration
  - dnsmasq config generation

#### Test: TestNetworkConfigWithStaticIP
- **Purpose**: Verifies static IP configuration
- **Coverage**:
  - Static IP configuration
  - systemd-networkd config generation

#### Test: TestCustomizerWithNetworkConfig
- **Purpose**: Verifies that a customizer starts with its configuration and
  that its overlay directory can be created

These tests carry the `integration` tag and need no ISO build tools. None of
them is skipped.

## Test Coverage Summary

### Device Profile Entity Tests
- Network phase configuration extraction
- ACL validation
- Authentication method validation
- Device role validation
- DHCP pool configuration

### SDN Policy Engine Tests
- State transitions, policy application, flow installation and VLAN
  transitions: unit suite, `pkg/sdn/policy/state_transition_test.go`

### ISO Network Config Tests
- Config generation, VLAN extraction and ACL extraction
- Writing the configs to an overlay directory

## Integration Flow Verification

No test runs the whole flow from profile to ISO to port. The tests check its
parts separately:

```
1. Device Profile (pkg/iso and pkg/sdn/policy tests)
   - Provisioning Network: VLAN 100, ACLs for HTTPS and DNS
   - Production Network: VLAN 200, permissive ACL
   - Quarantine Network: VLAN 300

2. Network Configs (pkg/iso/network_config_integration_test.go)
   - Configs generated from the device profile
   - Configs written to an overlay directory
   - dnsmasq and systemd-networkd configuration generated

3. Provisioning (pkg/sdn/policy/state_transition_test.go, as are 4 to 7)
   - Port state set to Provisioning
   - Applying a policy moves the port to Authorized, so the port is held in
     Provisioning without a policy until the device is enrolled

4. Enrollment
   - Port state: Provisioning -> Enrolled

5. Production Activation
   - Production policy applied
   - Port state: Enrolled -> Authorized
   - Policy VLAN is 200

6. Quarantine
   - Port state: Authorized -> Quarantined
   - Quarantine policy applied, policy VLAN is 300

7. Return to Production
   - Quarantine policy removed, production policy applied again
   - Port state is Authorized, policy VLAN is 200
```

## Mock Components

### recordingFlowController (`pkg/sdn/policy/state_transition_test.go`)
Implements the `policy.FlowController` interface for testing:
- Tracks installed flows
- Tracks deleted flows
- Provides flow listing
- Supports reset for clean test state

## Test Execution

### Run the ISO unit tests (runner, GRUB detector):
```bash
make test-pkg PKG=./test/integration/iso/
```

### Run all ISO integration tests:
```bash
make integration-test-iso
```

### Run the ISO VM tests (install and boot):
```bash
make integration-test-iso-vm
```

### Run all SDN integration tests:
```bash
make integration-test-sdn
```

### Run the network config tests:
```bash
go test -v -tags "integration $(make -s print-build-tags)" \
  -run 'NetworkConfig|ExtractionFromProfile' ./pkg/iso/
```

## Not Covered

- A run of the whole flow, from a device profile through a booted ISO to a
  switch port
- Persistence of the network configs across ISO rebuilds

## Conclusion

The tests verify:
- Device profile network configurations can be extracted and validated
- Network configs can be converted to SDN policies
- The policy VLAN changes at each phase transition
- The state machine refuses the invalid transitions the tests try
