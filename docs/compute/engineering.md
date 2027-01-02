# Compute — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/compute/`, `pkg/qemu/`, `pkg/swtpm/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Package layout

| Piece | Files / dirs |
|---|---|
| Orchestration | `orchestrator.go`, `provider.go`, `provider_vm.go`, `lifecycle.go` |
| Placement (library; nothing calls it) | `placement.go` |
| Port authentication | `port_auth.go` |
| QEMU/KVM VM backend | `qemu.go`, `qemu_create.go`, `qemu_disk.go`, `qemu_snapshot.go`, `qemu_suspend.go`, `qemu_migrate.go`, `qemu_console.go`, `qemu_logs.go`, `qemu_log_read.go`, `qemu_log_times.go`, `qemu_metrics.go`, `qemu_attest.go`, `register_qemu.go` |
| VM command line and QMP monitor | `pkg/qemu/`: `config.go`, `arch.go`, `qemu.go`, `monitor.go`, `monitor_blockdev.go`, `monitor_netdev.go` |
| GPU assignment and measurement | `gpu.go`, `gpu_spdm.go`, `launch_register.go` |
| VM operations | `vm_create.go`, `vm_stop.go`, `reboot.go`, `vm_capabilities.go`, `vm_ops_capabilities.go`, `vm_migrate.go`, `vm_receive.go`, `vm_ops_errors.go` |
| Containers | `container/`, `podman/` |
| Certificate port authentication (library; see [§9](#9-certificate-port-authentication-library)) | `network/` |
| Network boot | `pxe/` |
| Cloud providers | `aws/`, `azure/`, `gcp/` — **all build-tag gated** |
| Configuration, types and errors | `config.go`, `types.go`, `errors.go` |

## 2. Exported surface

```go
type Orchestrator interface        // the provider-agnostic contract
func NewOrchestratorForConfig(ctx context.Context, cfg *OrchestratorConfig, deps *Deps) (Orchestrator, error)
func NewLifecycleManager() *LifecycleManager
```

Types: `Instance`, `InstanceConfig`, `InstanceFilter`, `DiskInfo`,
`NetworkAttachment`, `PlaceVNICConfig`, `VNICPlacement`, `PortAuthConfig`,
`Deps`.

`NewOrchestratorForConfig` takes explicit `*Deps` rather than reaching for
globals — that is the injection point for storage, networking and attestation
in tests.

## 3. Cloud providers are compiled out by default

AWS, Azure and GCP support is behind build tags: `awscompute`, `azurecompute`,
`gcpcompute`, each with a `!tag` stub file (`stub.go`).

`ErrComputeProviderNotCompiled` is what a caller gets when it asks for a
provider the binary was not built with. **This is a first-class error, not a
panic**: a default build genuinely cannot create an AWS instance, and it says
so.

Cloud integration tests carry compound tags —
`cloud_integration && awscompute`, and one `floci_integration && awscompute`.
They do not run in an ordinary `make test`.

**Check the build tags before concluding a cloud path is broken.** The usual
cause of "the AWS provider does nothing" is a binary built without
`-tags awscompute`.

## 4. Configuration

`OrchestratorConfig` in `pkg/compute/config.go`; `platformd` reads it from the
`compute` block. **Write each key as this section spells it.** Most are one word
with no separator (`workdir`, `enablekvm`, `ovmfcode`), because the loader
matches them to the Go field name. Three groups have their own spelling:
`migration_listen_address`, `shared_storage` and the keys inside `aws`, `gcp`
and `azure` carry underscores. A key in any other spelling, such as `work_dir`
or `enable-kvm`, is ignored without an error.

`platformd` does not apply every key. `newComputeOrchestrator` starts from fixed
values and `applyLocalQEMUSettings` (`pkg/daemon/commands/serve.go`) copies the
rest:

| Applied | Keys |
|---|---|
| For every provider | `provider`, `workdir`, `aws`, `gcp`, `azure` |
| For the local VM provider only | `arch`, `qemubinary`, `ovmfcode`, `ovmfcodesecure`, `ovmfvars`, `networkbridge`, `enablekvm` (only `true` has an effect), `defaultmemory`, `defaultcpus`, `migration_listen_address`, `shared_storage` |
| Not applied by `platformd` | `type`, `defaultdisksize` (fixed at `10G`), `maxinstances` (fixed at 100), `ovssocketpath` (detected), `portauthenabled`, `autocleanup`, `debug` |

**Local virtualization:**

| Key | Meaning |
|---|---|
| `type` | Workload kind: `vm` or `container` |
| `provider` | Provider selection; empty is the local container provider |
| `workdir` | Where VM state lives |
| `enablekvm` | Hardware acceleration |
| `defaultcpus`, `defaultmemory`, `defaultdisksize` | Defaults for a new VM |
| `maxinstances` | Ceiling on instances |
| `autocleanup` | No code reads it |
| `debug` | Verbose backend logging |

**Guest architecture and firmware (local QEMU):**

| Key | Meaning |
|---|---|
| `arch` | Guest architecture: `x86_64` or `aarch64` |
| `qemubinary` | QEMU system emulator |
| `ovmfcode` | UEFI firmware code: OVMF on x86_64, AAVMF on aarch64 |
| `ovmfcodesecure` | UEFI firmware code for a Secure Boot VM |
| `ovmfvars` | UEFI vars template, copied once per instance |

An unset `arch` follows the host: `amd64` runs `x86_64` guests and `arm64` runs
`aarch64` guests. On any other host, `ApplyLocalQEMUDefaults` returns
`ErrUnsupportedHostArch` at config load unless `arch` is set. `Validate` refuses
a local VM config without a known `arch` (`ErrInvalidConfiguration`). Nothing
falls back to x86_64.

The other four keys default per `arch`. An unset key takes the default; a set
key is never replaced. A configured `arch` picks its own defaults, so
`arch: aarch64` on an amd64 host gets AAVMF and runs without KVM.

| Key | `x86_64` default | `aarch64` default |
|---|---|---|
| `qemubinary` | `qemu-system-x86_64` | `qemu-system-aarch64` |
| `ovmfcode` | `/usr/share/OVMF/OVMF_CODE_4M.fd` | `/usr/share/AAVMF/AAVMF_CODE.fd` |
| `ovmfcodesecure` | `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd` | `/usr/share/AAVMF/AAVMF_CODE.fd` |
| `ovmfvars` | `/usr/share/OVMF/OVMF_VARS_4M.fd` | `/usr/share/AAVMF/AAVMF_VARS.fd` |

The aarch64 defaults are the Alpine `aavmf` package's paths. AAVMF ships one
code image, so it is also the Secure Boot code default.

Every compute VM boots UEFI from pflash on both architectures:

- unit 0 is the code, read-only;
- unit 1 is the instance's own vars, converted to qcow2 from the template by
  `qemu-img convert` at `<workdir>/<instance>/nvram/OVMF_VARS.qcow2`.

The disk is qcow2 on both, because snapshots and migration need it. The
vars are qcow2 for the same reason: savevm refuses a VM while any writable
drive cannot hold an internal snapshot, and a raw pflash cannot.

| | `x86_64` | `aarch64` |
|---|---|---|
| Machine | `q35` (`q35,smm=on` with Secure Boot) | `virt,gic-version=host` under KVM (the host's GIC: GICv2 on a Raspberry Pi 4), `virt,gic-version=3` without |
| CPU | `host` under KVM, `max` without (TCG cannot take `host`) | `host` under KVM, `cortex-a72` without |
| KVM | on an amd64 host | on an arm64 host |
| vTPM device | `tpm-tis` | `tpm-tis-device` |
| Secure Boot pflash | `cfi.pflash01` `secure=on` global | none: `virt` has no SMM |

`pkg/qemu` builds the command line (`arch.go`). `qemu.Config.HostArch` injects
the host for tests; empty means the build host. An aarch64 `qemu.Config` with a
`Firmware` image instead boots U-Boot with `-bios`. That is the
`pkg/diskimage/qemuvirt` path, and compute never takes it.

**Networking:**

| Key | Meaning |
|---|---|
| `networkbridge` | Bridge new VNICs attach to |
| `ovssocketpath` | OVS control socket |
| `portauthenabled` | Whether a port attached with `AttachNetwork` must authenticate |

With `portauthenabled` on, a port attached with `AttachNetwork` goes through
the SDN policy engine ([`docs/sdn/`](../sdn/)), and `Validate` requires a
`PolicyEngine`. With it off, which is the default and what `platformd` runs, VMs
get network access without proving anything.

**Cloud (only meaningful with the matching build tag):** `ami_id`,
`instance_type`, `region` (AWS); `vm_size`, `resource_group`, `location`,
`subscription_id`, `image_reference` (Azure); `machine_type`, `project_id`,
`zone`, `source_image` (GCP).

`zone` appears in the GCP block and **is not** the platform's network zone. Two
different concepts, one key name.

## 5. Invariants

1. **A VM with a vTPM never uses the host TPM.** Create provisions a virtual
   TPM through `pkg/vtpm` / `pkg/swtpm` ([`docs/vtpm/`](../vtpm/)) unless
   `config.tpm.enabled` is false (`--tpm=false`).
2. **VMs boot UEFI firmware.** CreateVM refuses `bios`; Secure Boot
   (`uefi-secure-boot` or `secure_boot`) also needs `ovmfcodesecure`.
3. **CreateVM honours its config or refuses it.** Every `VMConfig` field is
   applied or refused with InvalidArgument naming it, before anything is
   created ([api.md §2](api.md#2-vm-lifecycle)); a failed `start` deletes the
   VM it created.
4. **A guest with a vTPM cannot migrate.** `MigrateVM` refuses it, live
   or cold, before it contacts the destination
   ([Error semantics](#error-semantics)).
5. **Migration is two-phase.** `PrepareMigration` and `FinalizeMigration` exist
   alongside `MigrateVM` precisely so a migration can be staged and confirmed;
   `vm_receive.go` is the receiving side. The receiver binds
   `compute.migration_listen_address` (defaults layer `0.0.0.0:0`, port 0 =
   ephemeral per receiver). An empty or non-`IP:port` value refuses the
   receiver with `MigrationListenAddressError` (`FAILED_PRECONDITION`); no
   address is assumed ([Configuration](#4-configuration)).
6. **Live migration requires shared storage.** The CLI says so on `--live`; the
   backend cannot copy a disk it does not share. `compute.shared_storage`
   reaches the orchestrator through `applyLocalQEMUSettings`
   (`pkg/daemon/commands/serve.go`).
7. **Placement decides where, port auth decides whether.** `placement.go` picks
   the network of a VNIC from the zone plan; `port_auth.go` decides whether the
   VNIC is allowed on it. Placement is a library: no orchestrator calls it.
8. **`ErrNoNetworkInZone`** means the network plan holds no zone of the
   requested name — a configuration gap, not a capacity problem.
9. **The fleet container attestor fails closed.** `container.FleetContainerAttestor`
   (`fleet_attestor.go`) serves the go-quicbaas `WithContainerAttestor` seam.
   - **Before any quote, it refuses:**
     - a trust level that does not use the host TPM;
     - a device other than this host's own record;
     - a device that is not activated or attested;
     - a profile with no usable golden baseline;
     - a request PCR value that contradicts the baseline.
   - **The baseline is checked on its own first.** The upstream check reports
     only the lowest-numbered mismatch, so a lower PCR added by the request
     could hide drift in a baseline PCR. The attestor quotes the baseline set
     alone, then quotes again with the request's extra PCRs only if it added
     any.
   - **When a quote does not match:**
     - a baseline PCR that differs from the quote is host drift
       (`ErrFleetHostDrift`). The attestor:
       1. records a cryptographic failure verdict, so the SDN quarantine
          observer isolates the host's port when SDN is wired;
       2. moves the device record to quarantined itself, so the host is
          contained without SDN or without a `NetworkPortID`. A device the
          observer already contained, or one suspended or revoked, is left
          as it is;
       3. asks the collector to re-attest the host.

       A step that fails does not stop the next one. Each failure is
       reported on the drift error (`VerdictErr`, `QuarantineErr` as
       `ErrFleetQuarantineFailed`, `ReattestErr`): a quarantine that did not
       happen is never reported as done;
     - a PCR that only the request supplied is a policy mismatch, not drift.
   - **Missing evidence is refused, never quarantined.** Evidence is missing
     when there is no quote, no measurement or no TPM.
   - **A pass records nothing.** The collector's scheduled quote remains the
     authority on the host's own verdict.

   `platformd` installs the attestor only when all of these exist:
   - `attestation.reporting.enabled`, which provides the control plane's own
     device record;
   - the device and profile services;
   - the attestation service;
   - a host TPM;
   - a container runtime binary.

   Without them, `AttestContainer` returns
   `ErrContainerAttestorNotAvailable`.
10. **A VM quote is verified under the scheme it declares.** `AttestVM` stamps
   `VMAttestationReport.SignatureAlgorithm` from the vTPM AK's key attributes
   (`VMAttestorDevice.GetAIKSignatureAlgorithm`); `VerifyVMAttestation` passes
   `VMAttestationEvidence.SignatureAlgorithm` to
   `vm.VerifyQuoteSignatureWithAlgorithm`, the one quote verifier
   ([`docs/attestation/engineering.md`](../attestation/engineering.md)
   invariant 12). The scheme is never inferred from the AK key type, so an
   RSA-PSS AK verifies and an absent, unknown or mismatched scheme fails.
   The container host-IAK path holds the same rule: `HostTPMProvider.VerifyQuote`
   takes the scheme from the IAK's key attributes (`vm.QuoteSignatureAlgorithm`),
   because the evidence type is the SDK's `orchestration.ContainerAttestation`
   and the verifier owns the IAK that signed it.
11. **Every VM starts with eight PCIe root ports.** A PCIe root bus takes no
   hot-plugged device, and a port cannot be added to a running VM, so
   `buildQEMUCommand` gives both architectures `rp1` to `rp8`
   (`qemu.RootPortCount`).
   - **One device per port.** Each hot-plugged disk and each entry of
     `qemu.Config.Interfaces` takes one. The first network interface, the
     boot disk and the other devices of the VM stay on the root bus. The ports
     follow them on the command line, so their PCI addresses do not move.
   - **A ninth device is refused** with `qemu.ErrNoRootPort`, which gives the
     number of ports. `AttachDisk` returns it under `ErrInvalidState`
     (`FAILED_PRECONDITION`) before it creates an image or a block node.
   - **QEMU says which ports are taken** (`Monitor.RootPortsInUse`). The
     orchestrator's disk list is not enough: a detached disk leaves the list
     when QEMU accepts the removal, but holds its port until the guest lets go.
   - **Cost on the host**, measured with QEMU 10.0 without KVM and with 512 MiB
     of guest memory: about 1.4 MiB of QEMU memory and 25 ms of start time on
     x86_64, and about 0.7 MiB and 10 ms on aarch64.
12. **A hot-plugged interface has no link until it is given one.**
   `Monitor.AddInterface` (`pkg/qemu/monitor_netdev.go`) adds the back end and
   the device with the link down; `SetLink` raises it. If QEMU refuses the
   device, the back end is removed again.
   - **A secondary interface has no open port before its verdict.** The
     orchestrator sets `HoldDown` on every interface but the management one,
     in `qemu.NetworkInterface` and in the `qemu.OVSConfig` of its port. The
     order is: create the TAP device, leave it down, put it on the bridge,
     start QEMU or hot-plug the device. `VM.Start` raises the TAP of the
     management interface and of no held one; a migration receiver raises
     none. A restart opens new ports by the same steps. Only the step that has
     the verdict raises the TAP; until it exists, a secondary interface
     carries no frame. After a start the orchestrator takes each held TAP down
     once more and fails the start if it cannot, then takes the links down.
   - **The first interface is the management interface.** A VM with network
     mode `none` has no interface, so `AttachInterface` refuses it with
     `InterfaceModeError`, which names the mode and matches `ErrInvalidState`
     (`FAILED_PRECONDITION`).
   - **`qemu.Config.RaiseLink` is the one place that raises a link** for
     `VM.Start`. Tests replace it, so none of them changes a link of the host
     they run on.
   - **Removal waits for the guest.** `Monitor.RemoveInterface` asks for the
     device back and removes the back end only when QEMU reports the device
     gone. If the caller's context ends first it returns
     `qemu.ErrInterfaceHeldByGuest`, the back end stays, and the call can be
     repeated.
   - **A port that could not be removed is not forgotten.** The orchestrator
     drops its record of a port only when the bridge port and the TAP device
     are both gone. `DetachInterface` returns the error and keeps the
     interface as detaching, and the abort of a migration receiver returns it
     and keeps the receiver. The next call does what is left; what an earlier
     call removed is no error. If the VM has exited in between, a detach or the
     next start removes the port.
   - **A monitor connection has one event reader.** The log stream and every
     removal share it. It runs until the connection closes, because the QMP
     library stops answering commands when an event finds no reader.
13. **An instance's lock comes before the orchestrator's.** Code that holds
   `qemuInstance.mu` can take `QEMUOrchestrator.mu`, as `DetachNetwork` does.
   No code takes an instance's lock while it holds the orchestrator's. `List`
   and `Close` copy the instances under the orchestrator's lock, release it and
   then lock one instance after the other. `Delete` takes the orchestrator's
   lock only to remove the entries of the instance. So a slow guest or a slow
   port holds up its own instance and no other one.

## 6. Streaming operations are transport-limited

Five gRPC RPCs stream and have **no non-streaming equivalent**:

- `AttachVMConsole` → `stream ConsoleOutput`
- `SendVMConsoleInput` → client-streaming
- `GetVMLogs` → `stream LogEntry`
- `AttachContainer` → `stream ConsoleOutput`
- `GetContainerLogs` → `stream LogEntry`

The QUIC layer's own comment records the consequence: *"The interactive console
and the log follow remain streaming-only and daemon-native"*
(`sdk/go/wire/quicwire/vm_ops_opcodes.go`). A console session is not available over
REST or MCP, and will not be — it is not a gap to close by adding a route.

A VM's log can be read in pages: `VMLogReader.ReadVMLogs` ([§8](#8-observability)).
Every transport serves it; see [api.md](api.md) §5.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/compute/*_test.go` | Config validation, placement, port auth, lifecycle, QEMU argument construction |
| Example | `example_swtpm_test.go` | Documented swtpm wiring |
| Bench | `pkg/compute/container/lifecycle_bench_test.go` | Container orchestrator create, lifecycle, get, list and attest; `make bench-compute` |
| Integration | `test/integration/compute/`, `test/integration/container/`, `test/integration/vtpm/` | The compute and container APIs over each transport; VMs with a vTPM |

`pkg/compute/podman` is one of the package trees `make test` excludes because it
needs a container runtime; it is covered by `make integration-test`.

Cloud integration tests need both `cloud_integration` and the provider tag.

## 8. Observability

`GetVMMetrics` and `GetContainerMetrics` are unary; `GetVMLogs` and
`GetContainerLogs` stream. `qemu_metrics.go` and `qemu_logs.go` are the QEMU-side
implementations.

**A VM's log is its serial transcript**, `serial.log` in the instance's work
directory. `StreamVMLogs` and `ReadVMLogs` use one reader, so both give the same
lines with the same times:

- **Times.** The transcript holds none. While the VM runs, the orchestrator looks
  at it once a second and records how far it has grown in `serial.log.times`. A
  line's time is that of the first record that covers the whole line, so it is
  the same in every read. Lines written while nothing follows the transcript get
  the time of the next look. The follow of a VM received by migration begins with
  the first read of its log.
- **Runs.** Each start empties the transcript and begins a new run.
- **Pages.** A page holds 500 lines unless the request names 1 to 5,000, and ends
  at 1 MiB with a whole line. A single longer line is a page of its own. A page
  with fewer lines is not the last one: `End` says so.
- **Cursor.** It names the run and a position. A cursor of an earlier run, or
  past the end, is a `LogPositionGoneError` that carries the oldest cursor still
  valid. One that is not at the start of a line is `ErrInvalidLogRequest`.
- **Unfinished lines.** A line without its end is held back until the end arrives
  or the VM stops.
- **`Since` and `Until`** compare with the line's time.

VM attestation results are observable through the attestation feature's event
surface, not through compute.

## 9. Certificate port authentication (library)

`pkg/compute/network` authenticates a network port from an x509 client
certificate and moves it between VLANs. **Nothing in the daemon imports it**; the
port authentication the platform runs is SDN's ([`docs/sdn/`](../sdn/)).

`NewNetworkAuthService` takes a policy extractor, an OPA evaluator, a flow
manager and an attestation verifier. `Authenticate`:

1. checks the certificate against `AuthConfig.TrustedCAs` and `RequiredOIDs`;
2. verifies TPM attestation when `RequireAttestation` is set;
3. asks an external OPA server when `RequirePolicyEvaluation` is set: it POSTs
   the input to `<OPAEndpoint>/v1/data/<OPAPolicyPath>` and reads `allow` and
   `assigned_vlan`. A missing result is a deny;
4. installs the production flow rules, or the quarantine rules again when that
   fails.

A port is `quarantine`, `enrolling`, `authorized` or `revoked`;
`AuthState.CanTransitionTo` holds the allowed changes. A revoked port can only
go back to `quarantine`. With `ReattestConfig.QuarantineOnFailure`, a port moves
to `quarantine` after `MaxFailures` failed re-attestations. The policy OIDs that
grant access belong to the deployment; the package defines none.

---

## 802.1X network attachment

Port authentication for VMs in the compute library, and how it relates to the SDN enrollment hook.

### Overview

The QEMU orchestrator can register a VM's network port with the SDN policy
engine (`pkg/sdn/policy`). The port then moves through the engine's 802.1X-style
states: provisioning when the VM is attached, authorized when the caller
activates it with a port policy.

This is a library option. A program that embeds `pkg/compute` sets
`PortAuthEnabled` and `PolicyEngine` and calls `AttachNetwork`. `platformd` does
neither, so VMs it creates have no authenticated port.

### Architecture

```
caller                QEMUOrchestrator              policy engine
  │                          │                            │
  │ AttachNetwork            │                            │
  │─────────────────────────►│ TAP device and OVS port    │
  │                          │ SetPortState(Provisioning) │
  │                          │───────────────────────────►│
  │ Start                    │                            │
  │─────────────────────────►│ boot the guest             │
  │                          │                            │
  │ ActivateInstance(policy) │ ApplyPolicy                │
  │─────────────────────────►│───────────────────────────►│ VLAN and ACL flows,
  │                          │                            │ state Authorized
```

### Port States

The states are `PortState` constants in `pkg/sdn/policy`:

| State | Description | Flows |
|-------|-------------|---------------------------------------|
| `PortStateUnconnected` | Port not in use | None |
| `PortStateProvisioning` | VM attached, not enrolled | The caller installs the provisioning flows |
| `PortStateEnrolled` | Enrolled, awaiting activation | None |
| `PortStateUnauthorized` | No valid authorization | Installs the unauthorized flows |
| `PortStateAuthenticating` | Authorization in progress | Passed through on the way to authorized |
| `PortStateAuthorized` | Production access | VLAN and ACL flows, installed by `ApplyPolicy` |
| `PortStateQuarantined` | Isolated for a compliance issue | Applied through the zone flow path |
| `PortStateBlocked` | Blocked, for example after revocation | Installs the blocking flows |

`policy.ProvisioningFlowGenerator` builds the provisioning flows: ARP, DHCP, DNS,
HTTPS to the ACME server and HTTP/HTTPS to the package repositories, with a
default drop. The compute orchestrator does not call it.

### Configuration

#### Enable Port Authentication

```go
config := &compute.OrchestratorConfig{
    Type:            compute.ComputeTypeVM,
    WorkDir:         "/var/lib/trusted-platform/vms",
    MaxInstances:    100,

    // Enable port authentication
    PortAuthEnabled: true,
    PolicyEngine:    policyEngine,  // From pkg/sdn/policy
}

orchestrator, err := compute.NewQEMUOrchestrator(config, logger)
```

#### Disable Port Authentication (Default)

```go
config := &compute.OrchestratorConfig{
    Type:         compute.ComputeTypeVM,
    WorkDir:      "/var/lib/trusted-platform/vms",
    // PortAuthEnabled defaults to false
    // PolicyEngine defaults to nil
}
```

### API

#### AttachNetwork

Attaches a network interface to a VM instance.

```go
err := orchestrator.AttachNetwork(ctx, instanceID, "eth0")
```

1. Creates a TAP device and an OVS port on `NetworkBridge`
2. When `PortAuthEnabled` is true, sets the port to `PortStateProvisioning` and
   records which port belongs to the instance; if that fails, it removes the
   TAP device and the port again

It returns `ErrNetworkAttachmentFailed` when the orchestrator has no OVS client.
A VM has one attached network at most; a second call fails. When
`PortAuthEnabled` is false, no port policy applies to the VM.

#### ActivateInstance

Moves a VM's network port to the authorized state.

```go
policy := &policy.PortPolicy{
    TenantID:  "tenant-1",
    VLAN:      100,
    ACLs: []policy.ACLRule{
        {
            Priority: 1000,
            Match:    policy.FlowMatch{IPProto: 6, TCPDst: 443},
            Action:   policy.FlowAction{Type: policy.FlowActionAllow},
        },
    },
    ExpiresAt: time.Now().Add(24 * time.Hour),
}

err := orchestrator.ActivateInstance(ctx, instanceID, policy)
```

This:
1. Looks up the port associated with the instance
2. Applies the policy with `ActivatePort`: the engine installs the VLAN and ACL
   flows and sets `PortStateAuthorized`
3. Sets the instance metadata `port_state` and `vlan`

It does not check that the VM has enrolled; the caller does that first. It fails
when port authentication is off, the policy is nil or the VM has no attached
network.

#### DetachNetwork

Detaches a network interface and cleans up port authentication.

```go
err := orchestrator.DetachNetwork(ctx, instanceID, "eth0")
```

1. When `PortAuthEnabled` is true, removes the port's policy and flows with
   `RemovePortAuth`; a failure is logged
2. Removes the TAP device and the OVS port
3. Removes the instance-to-port mapping

`Delete` does the same for a VM that is still attached. `Stop` leaves the port
and its state in place.

### Workflow Example

#### Enrollment Flow

```go
// 1. Create VM instance
instance, err := orchestrator.Create(ctx, deviceProfile)

// 2. Attach the network (the port enters the provisioning state)
err = orchestrator.AttachNetwork(ctx, instance.ID, "eth0")

// 3. Start the VM
err = orchestrator.Start(ctx, instance.ID)

// 4. The guest enrolls via ACME; the caller confirms it

// 5. Move the port to production
err = orchestrator.ActivateInstance(ctx, instance.ID, productionPolicy)
```

#### Integration with Enrollment Hook

`policy.SDNEnrollmentHook` handles enrollment and activation for ports in its own
MAC-to-port registry. It works on the policy engine directly and does not call
the compute orchestrator:

```go
// Configure enrollment hook
hook, err := policy.NewSDNEnrollmentHook(policy.SDNEnrollmentHookConfig{
    PolicyEngine: policyEngine,
    ProfileDAO:   deviceProfileDAO,
    // MACExtractor defaults to ARP-based extraction
})

// When a device enrolls (ACME certificate issued), its port becomes enrolled:
err = hook.OnEnrollmentComplete(event) // *policy.EnrollmentEvent

// When a device activates (POST /api/v1/device/activate), its policy is applied:
result, err := hook.ActivateDevice(plan) // policy.ActivationPlan
```

### Port Authentication Helper Functions

#### SetProvisioningState

Sets a port to the provisioning state. It installs no flows:

```go
config := &compute.PortAuthConfig{
    PortID:       "port-1",
    BridgeName:   "br0",
    PolicyEngine: policyEngine,
}

err := compute.SetProvisioningState(config)
```

#### ActivatePort

Applies a policy to a port:

```go
err := compute.ActivatePort(config, portPolicy)
```

#### GetPortState

Returns the current port state:

```go
state, err := compute.GetPortState(config)
// state is one of: PortStateUnconnected, PortStateProvisioning, etc.
```

#### RemovePortAuth

Removes a port's policy and flows:

```go
err := compute.RemovePortAuth(config)
```

### Error Handling

The helpers return `*compute.MessageError` for a missing config, port ID or
policy engine, and `*compute.WrappedError` around a policy engine failure.
A port the engine does not know surfaces as `policy.ErrPortNotFound`.

### Testing

```bash
make test-compute
make test-compute-coverage
```

---

## Network authentication library

Deep dive on `pkg/compute/network`: certificate port authentication, OPA evaluation and VLAN flow rules.

### Overview

The network authentication service (`pkg/compute/network`) is a library for x509 certificate-based port authentication with VLAN transitions, TPM attestation and OPA policy evaluation. Nothing in the daemon imports it; a program that embeds the platform builds the service itself.

### Architecture

```
                          Authentication Flow
+--------+     +----------------+     +----------------+     +----------------+
| Device |---->| mTLS with Cert |---->| Extract OIDs   |---->| TPM Attestation|
+--------+     +----------------+     +----------------+     +----------------+
                                                                     |
                                                                     v
+--------+     +----------------+     +----------------+     +----------------+
| VLAN   |<----| Install Rules  |<----| OPA Policy     |<----| Verify PCRs    |
| Change |     | (OpenFlow)     |     | Evaluation     |     +----------------+
+--------+     +----------------+     +----------------+
```

### Authentication States

| State | Description | VLAN Access |
|-------|-------------|-------------|
| `quarantine` | Initial state, restricted access | Quarantine VLAN |
| `enrolling` | Certificate enrollment in progress | Quarantine VLAN |
| `authorized` | Full network access granted | Production VLAN |
| `revoked` | Access denied, certificate or attestation failure | Quarantine VLAN |

#### State Transitions

`AuthState.CanTransitionTo` allows exactly these transitions:

| From | To |
|------|----|
| `quarantine` | `enrolling`, `authorized`, `revoked` |
| `enrolling` | `authorized`, `quarantine`, `revoked` |
| `authorized` | `quarantine`, `revoked` |
| `revoked` | `quarantine` (re-enrollment) |

### Configuration

#### AuthConfig

```go
config := &network.AuthConfig{
    QuarantineVLAN:          6,           // VLAN for compromised/untrusted devices
    ProductionVLAN:          11,          // Default production VLAN
    BridgeName:              "br0",       // OVS bridge name
    ControllerAddress:       "tcp:127.0.0.1:6653",
    OPAEndpoint:             "http://localhost:8181",
    OPAPolicyPath:           "network/authz",
    RequireAttestation:      true,        // Require TPM attestation
    RequirePolicyEvaluation: true,        // Require OPA evaluation
    SessionTimeout:          24 * time.Hour,
    TrustedCAs:              []*x509.Certificate{caCert},
    RequiredOIDs:            []asn1.ObjectIdentifier{
        networkAccessOID,    // deployment-defined; the package ships none
        productionAccessOID,
    },
    Reattest: &network.ReattestConfig{
        Enabled:             true,
        Interval:            6 * time.Hour,
        GracePeriod:         30 * time.Minute,   // checked, not applied
        MaxFailures:         3,
        QuarantineOnFailure: true,
        AttestationTimeout:  30 * time.Second,
    },
}
```

#### Creating the Service

```go
service := network.NewNetworkAuthService(
    network.WithLogger(logger),
    network.WithPolicyExtractor(extractor),
    network.WithOPAEvaluator(opaEvaluator),
    network.WithFlowManager(flowManager),
    network.WithAttestationVerifier(verifier),
)

if err := service.Initialize(ctx, config); err != nil {
    return err
}
defer service.Close()
```

### mTLS Port Authentication

Devices authenticate using x509 client certificates presented during mTLS handshake:

```go
request := &network.PortAuthRequest{
    PortID:           "eth0",
    Certificate:      clientCert,
    CertificateChain: []*x509.Certificate{intermediateCert},
    Nonce:            attestationNonce,
    ExpectedPCRs:     expectedPCRValues,
    Timeout:          30 * time.Second,
}

result, err := service.Authenticate(ctx, request)
if err != nil {
    // Handle authentication failure
    return err
}

if result.IsSuccessful() {
    fmt.Printf("Device authorized on VLAN %d\n", result.VLAN)
}
```

#### Authentication Result

```go
type AuthResult struct {
    PortID              string
    State               AuthState
    VLAN                uint16
    PolicyOIDs          []asn1.ObjectIdentifier
    AttestationVerified bool
    PolicyEvaluated     bool
    PolicyDecision      bool
    FlowRulesInstalled  bool
    Timestamp           time.Time
    ExpiresAt           time.Time
    SessionID           string
    DeviceID            string
    Errors              []string
}
```

### Policy OID Extraction

The service extracts policy OIDs from x509 certificate extensions to determine access levels:

#### Policy OIDs

The package defines only the standard extension OIDs (`OIDCertificatePolicies`
`2.5.29.32`, `OIDSubjectAltName` `2.5.29.17`, `OIDExtendedKeyUsage`
`2.5.29.37`). The access-granting policy OIDs belong to the deployment: they
are passed in through `AuthConfig.RequiredOIDs` and matched by the OPA policy.
The placeholder arc `1.3.6.1.4.1.99999` is forbidden in production code
(`pkg/sdn/zone/guards_test.go`); the examples below use it only as a placeholder.

#### Policy Extraction

```go
extractor := network.NewPolicyExtractor(
    network.WithPolicyExtractorLogger(logger),
)

info, err := extractor.ExtractPolicyInfo(ctx, certificate)
if err != nil {
    return err
}

// Check for required OIDs
for _, oid := range info.OIDs {
    fmt.Printf("Found policy OID: %s\n", oid.String())
}

// Validate required OIDs
requiredOIDs := []asn1.ObjectIdentifier{
    networkAccessOID,
}
if err := extractor.ValidateRequiredOIDs(ctx, cert, requiredOIDs); err != nil {
    // Missing required OID
    return err
}
```

#### PolicyInfo Structure

```go
type PolicyInfo struct {
    OIDs                 []asn1.ObjectIdentifier
    PolicyQualifiers     map[string]string
    CertificateSubject   string
    CertificateIssuer    string
    CertificateSerial    string
    CertificateNotBefore time.Time
    CertificateNotAfter  time.Time
    ExtendedKeyUsages    []x509.ExtKeyUsage
    KeyUsage             x509.KeyUsage
    IsCA                 bool
    DeviceID             string
    ExtractedAt          time.Time
}
```

### OPA Policy Evaluation

Access decisions are delegated to an Open Policy Agent server: the evaluator
POSTs `{"input": ...}` to `<OPAEndpoint>/v1/data/<OPAPolicyPath>` and reads
`allow` and `assigned_vlan` from the result. A missing result is a deny.

#### OPA Input

```json
{
  "device_id": "device-12345",
  "port_id": "eth0",
  "policy_oids": ["1.3.6.1.4.1.99999.1.2", "1.3.6.1.4.1.99999.1.3"],
  "certificate_subject": "CN=device-12345,O=Example",
  "certificate_issuer": "CN=Device CA,O=Example",
  "attestation_verified": true,
  "requested_vlan": 100,
  "additional_claims": {},
  "timestamp": "2030-01-01T00:00:00Z"
}
```

#### OPA Policy Example

```rego
package network.authz

import rego.v1

default allow := false

# Allow production access for attested devices with correct OIDs
allow if {
    input.attestation_verified
    has_network_access_oid
    has_production_access_oid
}

# Assign VLAN based on policy OIDs
assigned_vlan := 100 if {
    has_production_access_oid
}

assigned_vlan := 50 if {
    has_network_access_oid
    not has_production_access_oid
}

has_network_access_oid if {
    "1.3.6.1.4.1.99999.1.2" in input.policy_oids
}

has_production_access_oid if {
    "1.3.6.1.4.1.99999.1.3" in input.policy_oids
}
```

#### OPA Result

```go
type OPAResult struct {
    Allow           bool      `json:"allow"`
    AssignedVLAN    uint16    `json:"assigned_vlan,omitempty"`
    Reasons         []string  `json:"reasons,omitempty"`
    RequiredActions []string  `json:"required_actions,omitempty"`
    EvaluatedAt     time.Time `json:"evaluated_at"`
}
```

### OpenFlow Rule Management

The flow manager installs and removes OpenFlow rules for VLAN isolation:

#### Flow Rule Types

| Type | Priority | Purpose |
|------|----------|---------|
| `quarantine` | `QuarantinePriority` (default 200) | Restrict traffic to enrollment services |
| `production` | `ProductionPriority` (default 300) | Full network access with VLAN tagging |
| `drop` | caller-set | Block all traffic |
| `redirect` | caller-set | Redirect to captive portal |
| `rate_limit` | caller-set | Apply rate limiting |
| `monitor` | caller-set | Mirror traffic for monitoring |

Only `InstallQuarantineRules` and `InstallProductionRules` build rules
themselves; the other types are installed through `InstallRule` with the
priority the caller sets. `DefaultPriority` defaults to 100.

#### Flow Manager API

```go
flowManager := network.NewFlowManager(
    network.WithFlowManagerLogger(logger),
    network.WithFlowController(ovsController),
)

config := &network.FlowConfig{
    BridgeName:         "br0",
    ControllerAddress:  "tcp:127.0.0.1:6653",
    DefaultPriority:    100,
    QuarantinePriority: 200,
    ProductionPriority: 300,
}

if err := flowManager.Initialize(ctx, config); err != nil {
    return err
}

// Install quarantine rules (limited access)
err := flowManager.InstallQuarantineRules(ctx, "port-1", quarantineVLAN)

// Install production rules (full access)
err := flowManager.InstallProductionRules(ctx, "port-1", productionVLAN)

// Atomic VLAN transition
err := flowManager.TransitionVLAN(ctx, "port-1", quarantineVLAN, productionVLAN)

// Get current rules
rules, err := flowManager.GetRules(ctx, "port-1")

// Remove all rules for port
err := flowManager.RemoveRules(ctx, "port-1")
```

#### OpenFlow Actions

| Action | Description |
|--------|-------------|
| `output` | Forward to specific port |
| `drop` | Silently drop packet |
| `set_vlan` | Set VLAN ID |
| `strip_vlan` | Remove VLAN tag |
| `set_field` | Set a header field |
| `controller` | Send to controller for inspection |
| `flood` | Send to all ports |

### VLAN Transitions

#### Transition Flow

`Authenticate` moves a port by removing its rules, installing the production
rules (which also set the OVSDB port VLAN tag), and falling back to the
quarantine rules if that install fails; it then records the port state.
`Revoke` does the same with the quarantine rules.

`FlowManager.TransitionVLAN` is make-before-break instead: it installs the
rules for the new VLAN first, then removes the rules on the old VLAN, and keeps
the new rules even if a removal fails.

#### Transition Structure

```go
type VLANTransition struct {
    PortID        string
    FromVLAN      uint16
    ToVLAN        uint16
    FromState     AuthState
    ToState       AuthState
    Reason        string
    Timestamp     time.Time
    TransactionID string
    Success       bool
    Error         string
}
```

### Re-attestation

Continuous compliance through periodic re-attestation:

```go
// Trigger re-attestation
result, err := service.Reattest(ctx, portID, newNonce)
if err != nil {
    // Re-attestation failed, device may be quarantined
    return err
}

// Check if port needs re-attestation
state, _ := service.GetPortState(ctx, portID)
if state.NeedsReattest(config.Reattest.Interval) {
    // Initiate re-attestation
}
```

#### Failure Handling

- **Access during re-attestation**: rules are not touched while a re-attestation runs
- **Failure Count**: `PortState.FailureCount` tracks consecutive failures
- **Automatic Quarantine**: with `QuarantineOnFailure` set, the port moves to quarantine once `FailureCount` reaches `MaxFailures`

### Revocation

```go
// Revoke port access
err := service.Revoke(ctx, portID, "Certificate expired")
if err != nil {
    return err
}
// Port is now in revoked state on quarantine VLAN
```

### Error Types

| Error | Description |
|-------|-------------|
| `ErrAuthFailed` | Authentication failed |
| `ErrCertInvalid` | Certificate validation failed |
| `ErrPolicyViolation` | OPA policy denied access |
| `ErrAttestFailed` | TPM attestation failed |
| `ErrVLANFailed` | VLAN transition failed |
| `ErrOPAEvaluation` | OPA evaluation error |
| `ErrFlowRule` | OpenFlow rule error |
| `ErrOIDMissing` | Required OID not in certificate |
| `ErrPortNotFound` | Port not registered |
| `ErrStateTransition` | Invalid state transition |
| `ErrSessionExpired` | Authentication session expired |
| `ErrReattestRequired` | Re-attestation is due |
| `ErrInvalidConfig` | Invalid configuration or argument |
| `ErrContextCanceled` | Context canceled before the operation |
| `ErrServiceNotInitialized` | Service not initialized or already closed |

### Thread Safety

All operations are thread-safe:

- Service lifecycle flags are `atomic.Bool`
- Port state is held in a `sync.Map`
- Per-port rule lists are swapped with `sync.Map.CompareAndSwap`

---

## Embedded Podman runtime

How `pkg/compute/podman`, the embedded OCI runtime under the container orchestrator, works and what it does not do.

### Overview

The `pkg/compute/podman` package manages containers by running an OCI runtime
(crun or runc) directly. It talks to no container daemon and opens no daemon
socket. Image pulls run the host's `podman` or `skopeo` command.

[What the Runtime Does Not Do](#what-the-runtime-does-not-do) lists the parts of
the interface that have no effect.

### Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                          Embedded Podman Runtime                        │
│  (pkg/compute/podman)                                                   │
│                                                                         │
│  ┌───────────────────┐   ┌───────────────────┐   ┌───────────────────┐  │
│  │  PodmanManager    │   │     Runtime       │   │ ContainerAttestor │  │
│  │                   │   │                   │   │                   │  │
│  │  • Create/Start   │   │  • OCI Spec Gen   │   │  • OnStart/Stop   │  │
│  │  • Stop/Remove    │   │  • crun/runc exec │   │  • TPM Extend     │  │
│  │  • List/Inspect   │   │  • State Tracking │   │  • Quote/Verify   │  │
│  └────────┬──────────┘   └────────┬──────────┘   └────────┬──────────┘  │
│           │                       │                       │             │
│           └───────────────────────┼───────────────────────┘             │
│                                   │                                     │
│                           ┌───────▼───────┐                             │
│                           │  OCI Runtime  │                             │
│                           │  (crun/runc)  │                             │
│                           └───────────────┘                             │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Interfaces

#### PodmanManager Interface

```go
type PodmanManager interface {
    // Initialize initializes the embedded runtime
    Initialize(ctx context.Context) error

    // Image operations
    PullImage(ctx context.Context, imageRef string) error
    ListImages(ctx context.Context) ([]*Image, error)
    InspectImage(ctx context.Context, imageRef string) (*Image, error)
    RemoveImage(ctx context.Context, imageRef string, force bool) error

    // Container operations
    CreateContainer(ctx context.Context, config *ContainerConfig) (*Container, error)
    StartContainer(ctx context.Context, id string) error
    StopContainer(ctx context.Context, id string, timeout *int) error
    RemoveContainer(ctx context.Context, id string, force bool) error
    InspectContainer(ctx context.Context, id string) (*Container, error)
    ListContainers(ctx context.Context, all bool) ([]*Container, error)
    WaitContainer(ctx context.Context, id string) (int, error)
    GetContainerLogs(ctx context.Context, id string, follow bool, since *time.Time) (*ContainerLogs, error)

    // Attestation (optional - set via WithAttestor)
    SetAttestor(attestor ContainerAttestor)
    GetAttestor() ContainerAttestor

    // Lifecycle
    Close() error
    IsInitialized() bool
}
```

#### ContainerAttestor Interface

```go
type ContainerAttestor interface {
    // OnContainerStart measures container at startup
    OnContainerStart(ctx context.Context, container *Container) error

    // OnContainerStop records container stop measurement
    OnContainerStop(ctx context.Context, container *Container) error

    // GetContainerQuote generates TPM quote for container
    GetContainerQuote(ctx context.Context, containerID string, nonce []byte) (*ContainerQuote, error)

    // GetMeasurementLog returns measurement log for container
    GetMeasurementLog(ctx context.Context, containerID string) ([]*ContainerMeasurement, error)

    // VerifyQuote verifies a container quote against expected PCR
    VerifyQuote(ctx context.Context, quote *ContainerQuote, expectedPCR []byte) error
}
```

### Configuration

#### PodmanConfig

Top-level configuration for the embedded runtime:

```go
type PodmanConfig struct {
    // Storage paths
    StorageRoot string  // Default: /var/lib/containers/storage
    RunRoot     string  // Default: /run/containers/storage
    TmpDir      string  // Default: /run/libpod

    // Storage driver (overlay, vfs, btrfs, zfs, devmapper)
    GraphDriver string  // Default: overlay

    // OCI Runtime (crun, runc, youki, runsc, kata)
    OCIRuntime string   // Default: crun

    // Cgroup manager (systemd, cgroupfs); validated, not used
    CgroupManager string  // Default: systemd

    // Events logger (file, journald, none); not used
    EventsLogger string   // Default: file

    Namespace          string  // Not used
    NetworkConfigDir   string  // Default: /etc/cni/net.d; not used
    DefaultNetworkMode string  // Default: bridge
    DefaultImage       string
    Debug              bool

    // Timeouts
    Timeout     time.Duration  // Default: 30s; validated, not used
    StopTimeout int            // Default: 10 (seconds)

    // Limits
    MaxContainers int  // Default: 100

    // TPM access. This is a default for the container specification, which
    // ComputeOrchestrator.buildContainerSpec copies into
    // OrchestratorContainerSpec.TPMAccess before the container is measured.
    // It is not carried into RuntimeConfig or ManagerConfig.
    EnableTPMAccess bool  // Default: false

    // Registry configuration; not used
    RegistryAuth       map[string]*RegistryCredentials
    InsecureRegistries []string
}
```

#### RuntimeConfig

Low-level runtime configuration:

```go
type RuntimeConfig struct {
    Root            string  // Container storage root
    RunRoot         string  // Runtime state directory
    TmpDir          string  // Temporary files directory
    GraphDriverName string  // Storage driver name
    StaticDir       string  // Static libpod data
    VolumePath      string  // Volume storage path
    OCIRuntime      string  // OCI runtime binary
    ImageStorePath  string  // Image storage path
}
```

The runtime carries no TPM default. `/dev/tpm0` is granted only by
`ContainerConfig.TPMAccess`, which the orchestrator derives from the measured
`/dev/tpm0` mount (`PodmanContainerConfig.GrantsTPMDevice`). A caller that wants
a default puts it in the specification, where it is measured, before the
container is created.

`NewRuntime` requires the OCI runtime binary on `PATH` and returns
`ErrOCIRuntimeNotFound` without it.

### Usage

#### Basic Container Lifecycle

```go
// Create manager with default configuration
config := podman.DefaultPodmanConfig()
manager, err := podman.NewPodmanManager(config.ToManagerConfig())
if err != nil {
    return err
}

// Initialize the embedded runtime
ctx := context.Background()
if err := manager.Initialize(ctx); err != nil {
    return err
}
defer manager.Close()

// Pull image
if err := manager.PullImage(ctx, "docker.io/library/alpine:latest"); err != nil {
    return err
}

// Create container
containerConfig := &podman.ContainerConfig{
    Name:    "my-container",
    Image:   "docker.io/library/alpine:latest",
    Command: []string{"/bin/sh", "-c", "echo hello"},
}

container, err := manager.CreateContainer(ctx, containerConfig)
if err != nil {
    return err
}

// Start container
if err := manager.StartContainer(ctx, container.ID); err != nil {
    return err
}

// Wait for completion
exitCode, err := manager.WaitContainer(ctx, container.ID)

// Cleanup
timeout := 10
manager.StopContainer(ctx, container.ID, &timeout)
manager.RemoveContainer(ctx, container.ID, false)
```

#### With TPM Attestation

```go
// Create manager with attestor
manager, _ := podman.NewPodmanManager(
    config.ToManagerConfig(),
    podman.WithAttestor(myAttestor),
    podman.WithManagerLogger(logger),
)

// The attestor measures the container after each start and stop
if err := manager.StartContainer(ctx, id); err != nil {
    return err
}
// TPM PCR 14 extended, measurement log updated
```

`platformd` does not use this attestor. The container orchestrator measures the
configuration before the container runs; see
[Container Orchestrator](container-orchestrator.md).

### Container Configuration

#### ContainerConfig Fields

```go
type ContainerConfig struct {
    Name        string              // Container name (required, unique)
    Image       string              // Image reference (required)
    Command     []string            // Command to run (default /bin/sh)
    Entrypoint  []string            // Not applied
    Environment map[string]string   // Environment variables
    Labels      map[string]string   // Container labels
    Mounts      []Mount             // Volume/bind mounts
    Ports       []PortMapping       // Not applied
    Resources   *ResourceLimits     // Resource limits
    TPMAccess   bool                // TPM device access
    NetworkMode string              // Not applied
    User        string              // Not applied
    WorkDir     string              // Working directory (default /)
    Hostname    string              // Container hostname
    Privileged  bool                // Privileged mode
    ReadOnly    bool                // Read-only root filesystem
    AutoRemove  bool                // Not applied
    StopTimeout *int                // Not applied; pass the timeout to StopContainer
    CapAdd      []string            // Linux capabilities to add (ignored if Privileged)
    CapDrop     []string            // Linux capabilities to drop (ignored if Privileged)
    SecurityOpt []string            // Not applied
    DNS         []string            // Not applied
    DNSSearch   []string            // Not applied
}
```

#### Resource Limits

```go
type ResourceLimits struct {
    MemoryLimit       int64    // Memory limit in bytes
    MemoryReservation int64    // Memory soft limit in bytes
    MemorySwap        int64    // Memory+swap limit in bytes
    CPUQuota          int64    // CPU quota (microseconds per period)
    CPUPeriod         int64    // CPU CFS period (microseconds)
    CPUShares         int64    // CPU shares (relative weight)
    CPUs              float64  // Not applied; use CPUQuota and CPUPeriod
    PidsLimit         int64    // Process limit
}
```

#### TPM Device Access

`TPMAccess` gives the container the host's TPM device:

```go
config := &podman.ContainerConfig{
    Name:      "tpm-aware-container",
    Image:     "my-app:latest",
    TPMAccess: true,  // Adds the /dev/tpm0 device (char 10:224)
}
```

### What the Runtime Does Not Do

- **Root filesystem**: `CreateContainer` creates an empty
  `<RunRoot>/bundles/<id>/rootfs` directory and writes `config.json` beside it.
  It does not unpack the image. A command starts only if it is reachable through
  a mount.
- **Images**: `PullImage` runs `podman pull`, or
  `skopeo copy docker://… dir:<ImageStorePath>/<name>` when that fails, and
  returns `ErrImagePullFailed` when neither works. `ListImages` returns an empty
  list and `InspectImage` returns the reference it was given.
- **Logs**: each start gives the container two new files in its bundle,
  `stdout.log` and `stderr.log`, and `GetContainerLogs` reads them. The lines
  have no times, so `since` leaves an output out only when nothing was written
  to it from that time on. The files grow until the next start or the removal of
  the container. An output of more than 64 MiB is refused and not cut.
- **Network**: each container gets new pid, network, ipc, uts and mount
  namespaces. No network is set up in the network namespace.
- **Container limit**: at `MaxContainers`, `CreateContainer` returns a
  `ContainerError` that wraps `ErrContainerAlreadyExists`.

### Package Structure

```
pkg/compute/podman/
├── config.go           # Configuration types (PodmanConfig, ManagerConfig)
├── manager.go          # PodmanManager implementation
├── manager_ops.go      # PodmanManager operations
├── runtime.go          # Embedded OCI runtime (crun/runc invocation)
├── types.go            # Container, Image, and related types
├── attestation.go      # ContainerAttestor interface and types
├── attach.go           # Container attach
├── exec.go             # Container exec
├── metrics.go          # Container metrics
├── pty_linux.go        # PTY support (pty_other.go elsewhere)
├── errors.go           # Typed error definitions
└── *_test.go           # Unit tests
```

### Error Handling

Callers match the sentinel errors with `errors.Is` and the types with `errors.As`:

```go
var (
    ErrClientNotConnected       = errors.New("client not connected")
    ErrImageNotFound            = errors.New("image not found")
    ErrContainerNotFound        = errors.New("container not found")
    ErrContainerAlreadyExists   = errors.New("container already exists")
    ErrContainerNotRunning      = errors.New("container is not running")
    ErrContainerAlreadyRunning  = errors.New("container is already running")
    ErrInvalidContainerConfig   = errors.New("invalid container configuration")
)

// Wrapped errors for context
type ImageError struct {
    ImageRef  string
    Operation string
    Err       error
}

type ContainerError struct {
    ContainerID string
    Operation   string
    Err         error
}

type RuntimeError struct {
    Operation string
    Err       error
}

type ConfigValidationError struct {
    Field   string
    Message string
}
```

### Security Considerations

#### Trust Boundary

The manager, the runtime and the attestor run in the calling process, which is
`platformd` when the container orchestrator uses them. The OCI runtime is a
separate host binary that this process executes, and the host's `podman` or
`skopeo` pulls the images. All of them belong to the trusted base.

#### Measurements

With a `ContainerAttestor` set (`podman.WithAttestor`):

- `OnContainerStart` runs after the container has started. It extends PCR 14
  with a SHA-256 digest over the container ID, the image reference, the image
  digest if known, the name, the command and the creation time.
- `OnContainerStop` extends PCR 14 with a digest over the container ID, the exit
  code and the finish time.
- Both events go into the container's measurement log.
- `VerifyQuote` compares the quote's PCR value with the expected one and replays
  the measurement log. The caller verifies the quote signature.

### OCI Runtime Support

`PodmanConfig.Validate` accepts `crun` (default), `runc`, `youki`, `runsc` and
`kata`.

---

## VM migration

Deep dive on cold and live VM migration: modes, transport security and the inter-daemon handshake.

Live and cold VM migration move a running guest from one `platformd` (the
**source**) to a peer `platformd` (the **destination**) over a mutually
authenticated, CA-secured channel. Migration is available only on the local
QEMU/KVM provider (`compute.provider: local-qemu`); container and cloud
providers reject the operation with a typed capability error.

### Modes

| Mode | Shared storage | What streams | Guest downtime |
|------|----------------|--------------|----------------|
| **Cold** (default) | Not required | Guest RAM **and** block devices | Guest is paused for the transfer |
| **Live** | **Required** | Guest RAM only (disks are already reachable) | Guest keeps running during the transfer |

Cold migration copies the disks alongside RAM. Live migration streams only RAM,
so it needs the guest's disk on storage that both hosts reach, and a request
without it fails with a typed error instead of falling back to cold.

### Requirements

Both modes need:

- a running guest (`ErrInstanceNotRunning` otherwise);
- a guest without a TPM. A VM has one by default, so create a VM that is to
  migrate with `platformctl compute create --tpm=false`. A guest with a vTPM is
  refused ([Error semantics](#error-semantics));
- the same guest architecture on both hosts;
- a certificate from the same platform CA on both daemons.

Live migration also needs:

- `compute.shared_storage.enabled: true` on the source and the destination;
- the guest's disk at `<work dir>/<instance id>/disk.qcow2` on the source
  (`ErrLiveMigrationDiskLayout` otherwise). The disk of a guest that arrived by
  cold migration is stored elsewhere, so that guest can migrate again only cold;
- on the destination, a compute work directory inside
  `compute.shared_storage.mount_path`, with the same layout as on the source.
  The receiver refuses an empty mount path, a disk outside the mount and a
  missing disk image.

```yaml
compute:
  provider: local-qemu
  shared_storage:
    enabled: true          # gates live migration
    backend: nfs           # informational
    mount_path: /vms       # the receiver opens the disk only below this path
```

With `shared_storage.enabled: false` (or omitted), a live request returns
`FAILED_PRECONDITION`.

### Transport security

Every migration stream is TLS-encrypted and mutually authenticated against the
**shared platform CA**; there is no plaintext path. Two trust legs are involved:

1. **Control plane (inter-daemon handshake)** — the source dials the
   destination daemon's gRPC endpoint using an mTLS client certificate issued
   on demand from the platform CA (`ClientAuth` EKU, one-day validity). The
   destination's server certificate is validated against the CA bundle. Both
   daemons already share the platform CA as their trust root.

2. **Data plane (QEMU migration stream)** — the guest bytes travel over QEMU's
   `tls-creds-x509` channel:
   - The **destination** issues a short-lived **server** certificate for its
     hostname (`ServerAuth` EKU) and launches the receiving QEMU with
     `-object tls-creds-x509,endpoint=server,verify-peer=on`.
   - The **source** issues a short-lived **client** certificate (`ClientAuth`
     EKU), installs it on the running guest's QMP monitor as
     `tls-creds-x509,endpoint=client,verify-peer=on`, and pins the
     destination hostname via `migrate-set-parameters tls-hostname`.

All migration certificates are ephemeral (one-day validity) and issued through
the QuicBaaS SDK CA surface — the same platform CA that issues the daemon's own
TLS identity and vTPM EK certificates.

### Inter-daemon handshake

The destination side of a migration is exposed as two RPCs on the
`ComputeService`, served on the same gRPC TCP and Unix-socket listeners as every
other compute method, and on REST, QUIC and MCP through the same service
([api.md §3](api.md#3-vm-disks-snapshots-and-migration)):

```protobuf
// Inter-daemon migration handshake (destination side)
rpc PrepareMigration(PrepareMigrationRequest) returns (PrepareMigrationResponse);
rpc FinalizeMigration(FinalizeMigrationRequest) returns (FinalizeMigrationResponse);
```

```protobuf
message VMMigrationSpec {
  int32  memory_mb    = 1;
  int32  cpus         = 2;
  string disk_size    = 3;
  string boot_mode    = 4;
  bool   secure_boot  = 5;
  bool   enable_kvm   = 6;
  bool   tpm_enabled  = 7;
  string network_mode = 8;
  string mac_address  = 9;
  string arch         = 10;  // source guest arch: "x86_64" | "aarch64"; empty = x86_64
  repeated VMMigrationInterface interfaces = 11;  // every interface, the management interface first; empty = the one interface of network_mode and mac_address
}

message VMMigrationInterface {
  string id                    = 1;
  string network               = 2;
  string mac_address           = 3;
  repeated string ip_addresses = 4;
  string root_port             = 5;
  bool   management            = 6;
}

message PrepareMigrationRequest {
  string vm_id   = 1;   // source instance id (informational)
  string vm_name = 2;   // guest name
  string mode    = 3;   // "cold" | "live"
  VMMigrationSpec spec = 4;
}

message PrepareMigrationResponse {
  Status status       = 1;
  string receiver_id  = 2;   // token returned to FinalizeMigration
  int32  port         = 3;   // TCP port the receiver listens on
  string tls_hostname = 4;   // hostname the source pins in migration tls-creds
}

message FinalizeMigrationRequest {
  string receiver_id = 1;
  bool   commit      = 2;    // true = register/resume received VM, false = abort
}

message FinalizeMigrationResponse {
  Status status = 1;
}
```

#### Flow

```
Source platformd                         Destination platformd
----------------                         ---------------------
MigrateVM(vm, dest:port, {live?})
  │
  ├── PrepareMigration (mTLS gRPC) ─────▶ refuse spec.arch ≠ this host's guest arch
  │                                       materialize server tls-creds (CA)
  │                                       launch receiver QEMU:
  │                                         -incoming defer
  │                                         -object tls-creds-x509,endpoint=server
  │                                       QMP: migrate-set-parameters tls-creds
  │                                       QMP: migrate-incoming tcp:LISTEN:PORT
  │   ◀── {receiver_id, port, tls_hostname}
  │
  ├── install client tls-creds on source QMP monitor (CA-issued)
  ├── migrate-set-parameters {tls-creds, tls-hostname=dest}
  ├── (cold only) pause guest + enable "block" capability
  ├── migrate tcp:dest:PORT ─────────────▶ receiving QEMU accepts TLS stream
  ├── poll query-migrate until completed
  │
  ├── FinalizeMigration{commit=true} ───▶ QMP: cont (resume received guest)
  │   ◀── {success}
  │
  └── quit source QEMU, drop local bookkeeping
```

After a successful migration the VM belongs to the destination under a new
instance ID. The source removes the VM's work directory; after a live migration
it keeps the shared disk.

The source names its guest's architecture in `spec.arch` (`compute.arch`, the
guest every VM on that host runs). The destination builds its receiver from its
own `compute.arch`, and QEMU cannot load an x86_64 guest into an aarch64
machine or the reverse, so a destination of another architecture refuses the
spec before it issues credentials or starts a receiver. An empty `arch` is
`x86_64`, the guest a configuration without an arch builds.

The guest keeps the address of its management interface. The destination takes
it from the first entry of `spec.interfaces`, and from `spec.mac_address` when
the source sends no list. If both are there and differ, it refuses the spec
before it issues credentials.

If a step fails before the stream starts, the source calls
`FinalizeMigration{commit=false}`. If the stream fails, the source first rolls
back (cancels the migration and resumes a cold-paused guest) and then makes the
same call. The destination stops the receiver and removes its TLS material. If
the committing `FinalizeMigration` itself fails, the source returns
`ErrMigrationFailed` and does not roll back; check both hosts before you start
the guest again.

A destination also stops a receiver that has had no transfer in progress for 30
minutes (`receiverLifetime`). The source's migration coordinator keeps the
receiver token between the two calls.

### Triggering a migration

`MigrateVM` addresses the destination by the **host:port of its daemon gRPC
endpoint**:

```
rpc MigrateVM(MigrateVMRequest) returns (MigrateVMResponse);

message MigrateVMRequest {
  string vm_id                 = 1;
  string destination_host      = 2;  // dest daemon gRPC host:port
  bool   live_migration        = 3;  // requires shared storage
  uint64 bandwidth_limit_mbps  = 4;  // 0 = unlimited
}
```

The source combines `destination_host` with the receiver `port` returned by
`PrepareMigration` to form the QEMU migrate URI (`tcp:<host>:<port>`).

The destination's receiver binds `compute.migration_listen_address` (`LISTEN`
and `PORT` in the flow above). By default that is `0.0.0.0:0`: every address,
with an ephemeral port per receiver. Set it to the migration network's address
to keep the stream on that network, and give it a fixed port when a firewall
needs one ([Configuration](#4-configuration)).

### Error semantics

`MigrateVM`, on the source:

| Condition | gRPC status |
|-----------|-------------|
| Empty destination or VM id | `INVALID_ARGUMENT` |
| Unknown VM | `NOT_FOUND` |
| VM not running | `FAILED_PRECONDITION` |
| Guest has a vTPM, and the destination is not appraised or no appraiser is wired (`ErrMigrationDestinationNotAppraised`) | `FAILED_PRECONDITION` |
| Guest has a vTPM, and the destination is appraised at a lower class than the source (`ErrMigrationDestinationClassLower`) | `FAILED_PRECONDITION` |
| Guest has a vTPM, and the destination is appraised at an equal or higher class: the TPM state cannot be moved yet (`ErrMigrationVTPMUnsupported`) | `FAILED_PRECONDITION` |
| Live migration without shared storage, or with the disk outside its work directory | `FAILED_PRECONDITION` |
| Migration coordinator or TLS provider not configured (no CA) | `FAILED_PRECONDITION` |
| Orchestrator does not support VM migration | `FAILED_PRECONDITION` |
| The destination refused the guest, or the stream failed (`ErrMigrationFailed`) | `INTERNAL` |

`PrepareMigration` and `FinalizeMigration`, on the destination:

| Condition | gRPC status |
|-----------|-------------|
| Missing spec or receiver id | `INVALID_ARGUMENT` |
| An interface list this host would not have made, or `mac_address` differs from it (`ErrInvalidInterface`) | `INVALID_ARGUMENT` |
| Unknown receiver on finalize | `NOT_FOUND` |
| TLS provider not configured (no CA) | `FAILED_PRECONDITION` |
| Live migration without shared storage | `FAILED_PRECONDITION` |
| Guest has a vTPM | `FAILED_PRECONDITION` |
| Source guest arch differs from the destination's (`MigrationArchMismatchError`) | `FAILED_PRECONDITION` |
| `compute.migration_listen_address` unset or not an `IP:port` (`MigrationListenAddressError`) | `FAILED_PRECONDITION` |
| Receiver launch or stream failure | `INTERNAL` |

`platformd` wires the migration coordinator and TLS provider for the
`local-qemu` provider when it has the platform CA. The operator sets only the
optional `shared_storage` block and `migration_listen_address`.

---

## swtpm integration

How `pkg/compute` (the QEMU orchestrator) provisions and runs a `pkg/swtpm` instance for a VM.

### Overview

The QEMU orchestrator gives a VM a TPM 2.0 device backed by a software TPM
(swtpm), unless the VM is created with the TPM disabled. The orchestrator
initializes the TPM state, starts swtpm before the guest and stops it when the
guest exits.

### Architecture

#### Components

1. **QEMUOrchestrator**: manages the VM instances
2. **qemuInstance**: holds its swtpm as the `tpmEmulator` interface
   (`swtpm tpmEmulator`)
3. **swtpm.SWTPM**: the implementation in `pkg/swtpm`, the default
   `tpmEmulator` that the orchestrator's `emulatorFor` seam opens

`Create` sources the swtpm in `provisionVTPM` (`pkg/compute/qemu.go`):

- **vTPM generator configured**: the VM gets the device profile's `pkg/vtpm`
  bundle, looked up or generated on first use, with a CA-issued EK when the vTPM
  service has a CA. State lives in `{bundle StoragePath}/tpm/` and the socket is
  the bundle's `SocketPath`.
  `platformd` configures the generator when its vTPM service exists.
- **No generator**: `Create` fails with `ErrVTPMIdentityRequired` before it
  allocates anything: no process, no work directory and no lifecycle record.
  There is no swtpm without a bundle. A VM created with its TPM disabled needs
  no generator.

#### Lifecycle Flow

```
Create VM → look up or generate the vTPM bundle → open its swtpm
                ↓
Start VM → start swtpm → wait for the socket → start QEMU
                ↓
VM running → swtpm running
                ↓
VM exits → stop swtpm → record the exit
                ↓
Delete VM → stop swtpm → remove the VM's work directory (the bundle is kept)
```

### Configuration and Lifecycle

#### TPM Configuration

| Setting | Value |
|---------|-------|
| TPM version | 2.0 |
| PCR banks | SHA-256 |
| Mode | QEMU mode: `--ctrl type=unixio` |
| Log level | 20 |
| State directory | `{bundle StoragePath}/tpm/` |
| Socket path | The bundle's `SocketPath` |

#### Creation

- Looks up the device profile's vTPM bundle, or generates it
- Runs `swtpm_setup` if the state is not initialized; existing state is reused

#### Startup

- Starts swtpm before QEMU
- Waits up to 5 seconds for the socket
- Passes the socket path to QEMU via `-chardev` and `-tpmdev`

#### Shutdown

- Stops swtpm when the VM exits: SIGTERM, then SIGKILL after 5 seconds
- Keeps the TPM state for the next boot

#### Deletion

- Stops swtpm if it still runs
- Removes the VM's work directory
- Keeps the vTPM bundle and its TPM state, which belong to the device profile

### Usage

#### Basic Example

```go
// Create orchestrator
config := DefaultOrchestratorConfig(ComputeTypeVM)
orch, err := NewQEMUOrchestrator(config, logger)

// A VM with a TPM needs a vTPM generator; ca issues the EK certificates
service, err := vtpm.NewService(vtpmConfig, logger, ca)
generator, err := vtpm.NewGenerator(nil, service, logger)
orch.SetVTPMGenerator(generator)

// Create a VM; it gets a TPM
profile := &entities.DeviceProfile{
    ID:   1,
    Name: "my-vm",
}
instance, err := orch.Create(ctx, profile)
// The profile's vTPM bundle is generated on first use

// Start the VM; swtpm starts first
err = orch.Start(ctx, instance.ID)
// swtpm is running and connected to QEMU

// Stop the VM; swtpm stops when it exits
err = orch.Stop(ctx, instance.ID)

// Delete the VM; the vTPM bundle is kept
err = orch.Delete(ctx, instance.ID)
```

#### TPM Socket Path

The TPM socket path is stored in instance metadata:

```go
instance, err := orch.Get(ctx, instanceID)
tpmSocket := instance.Metadata["tpm_socket"]
```

`Start` updates this value, and the path QEMU receives, to the socket swtpm
listens on (see [Long Socket Paths](#long-socket-paths)). A VM on a vTPM bundle
also carries the bundle's ID in `Metadata["vtpm_bundle_id"]`.

#### Disabling TPM

The per-instance switch is `VMSpec.DisableTPM` (`pkg/compute/vm_create.go`),
which the daemon sets from a CreateVM request carrying `tpm.enabled: false`
(`platformctl compute create --tpm=false`). `CreateWithSpec` sets
`TPMEnabled: !spec.DisableTPM` and, when it is enabled, provisions the TPM
before it returns; plain `Create` is `CreateWithSpec` with an empty `VMSpec`,
so it always asks for a TPM and is refused without a vTPM generator. `Start`
launches swtpm whenever the instance holds one, so setting `instance.Config.TPMEnabled = false` after
`Create` has no effect.

### Implementation Details

#### provisionVTPM

`provisionVTPM` (`pkg/compute/qemu.go`) gives an instance its swtpm:
1. Looks up the profile's bundle, or generates it
2. Opens an swtpm on the bundle's state with QEMU mode enabled

`CreateWithSpec` refuses a TPM VM without a vTPM generator
(`requireVTPMGenerator`) before it gets this far.

#### Start Sequence

1. Check the instance state (must be `StateStopped`)
2. Set the state to `StateStarting`
3. Start the swtpm daemon
4. Wait for its socket (5 s timeout)
5. Start QEMU
6. Wait for the QMP monitor (30 s timeout)
7. Set the state to `StateRunning`

#### VM Exit

A background goroutine waits for the QEMU process. When it exits, the goroutine
stops swtpm and then records the exit on the instance. QEMU ends its swtpm when it
quits, so the goroutine calls `Stop` on an swtpm that no longer runs too: that
copies the TPM state back, and the VM can start again. Delete and `Close` do the
same.

#### Error Handling

A failure of swtpm, its socket, QEMU or the monitor sets the instance to
`StateError` and stops swtpm. A missing `swtpm` binary is reported as
`ErrSWTPMNotInstalled`.

### Testing

#### Unit Tests

`pkg/compute/qemu_swtpm_test.go` replaces swtpm, swtpm_setup and qemu-img
with in-memory fakes through the orchestrator's `emulatorFor` and
`createDisk` seams, so the tests need none of the binaries and never skip:

- `TestQEMUOrchestrator_SWTPM_DeleteStopsRunningSWTPM`: Delete stops swtpm
- `TestQEMUOrchestrator_SWTPM_MultipleInstances`: one socket and state directory per profile
- `TestQEMUOrchestrator_SWTPM_CleanupOnError`: no instance kept after a failure
- `TestQEMUOrchestrator_SWTPM_Bundle`: a VM boots against its profile's vTPM bundle

```bash
make test-pkg PKG=./pkg/compute/ TESTFLAGS=-run=TestQEMUOrchestrator_SWTPM
```

#### Integration Tests

`test/integration/vtpm/qemu_swtpm_test.go` creates and deletes a VM with
a vTPM generator and the real swtpm_setup, qemu-img and OVMF firmware. It runs
in the devcontainer, and a missing binary fails it:

```bash
make integration-test-vtpm
```

### Requirements

#### System Dependencies
- `swtpm` - Software TPM emulator
- `swtpm_setup` - TPM state initialization tool
- `qemu-system-x86_64` (amd64 host) or `qemu-system-aarch64` (arm64 host) -
  QEMU virtualization

#### Installation

```bash
# Debian/Ubuntu
sudo apt-get install swtpm swtpm-tools qemu-system-x86

# Fedora/RHEL
sudo dnf install swtpm swtpm-tools qemu-kvm

# Alpine arm64 (the Raspberry Pi 4 compute template)
apk add qemu-system-aarch64 qemu-img swtpm swtpm-tools aavmf
```

### QEMU Integration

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

### State Persistence

#### State Files

The state directory contains:
- `tpm2-00.permall` - permanent state
- `.lock` - lock file
- `swtpm.sock` - Unix socket, present while swtpm runs
- `swtpm.log` - swtpm log, always beside the socket

`swtpm_setup` writes to a private `.swtpm-init-*` directory beside the state
directory, and its output is copied into the state directory.

#### Long Socket Paths

A Unix socket path must be shorter than 104 bytes (`unixSocketPathMax`,
`pkg/swtpm`). swtpm runs in the state directory when the socket path fits.
When it does not fit, `Start` creates a private run directory with a short name
(`.s` and a random suffix) two levels above the state directory:

- The state files are copied into it, and swtpm runs there with its socket
  (`s.sock`) and log
- `Stop` copies the `tpm2-*` and `.lock` files back and removes the run
  directory. After an swtpm that ended by itself, the next `Start` does the same
- When the copy fails, `Stop` and `Start` return the error. The run directory
  stays, because it holds the only copy of the newest state, and no swtpm starts
  until the copy succeeds. The VM stays stopped meanwhile: its start and its
  delete return the error, remove nothing, and work once the copy succeeds

If that path is still too long, `Start` fails with `ErrSocketPathTooLong`; use a
shorter compute work directory. swtpm never uses the system temporary directory.

### Security Considerations

- Each vTPM bundle has its own state directory and socket
- The state directory has mode 0700; the state files and the log have mode 0600
- `pkg/swtpm` refuses a state path that is a symbolic link or that the process
  does not own (`ErrNotOwned`)
- The state is not encrypted at rest by the orchestrator
- A VM with a vTPM cannot be migrated ([VM Migration](#vm-migration))

### Troubleshooting

#### swtpm not starting
- Check if swtpm is installed: `which swtpm`
- Check logs: `swtpm.log` beside the socket named in `Metadata["tpm_socket"]`
- Verify that the state directory belongs to the daemon's user and has mode 0700

#### Socket not ready
- Check that the socket file exists beside the log
- Verify swtpm process is running: `ps aux | grep swtpm`
- Check for SELinux/AppArmor denials

#### TPM not visible in VM
- Verify QEMU sees TPM: Check QEMU command line
- Check guest OS: `ls -la /dev/tpm0`
- Verify OVMF firmware supports TPM

### Standards and references

- [swtpm GitHub](https://github.com/stefanberger/swtpm)
- [TPM 2.0 Specification](https://trustedcomputinggroup.org/resource/tpm-library-specification/)
- [QEMU TPM Documentation](https://qemu.readthedocs.io/en/latest/specs/tpm.html)

---

### Settings in the platform configuration

`platformd` reads these keys from the `compute:` section of its configuration
file. Write each key as the table spells it: `platformd` ignores an unknown key
in this section without an error. [Configuration](#4-configuration) explains the
spelling.

These keys select the provider and the place for the files of local VMs:

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `compute.provider` | string | `local-container` | The provider that runs the workloads: `local-container`, `local-qemu`, `aws`, `gcp` or `azure`. |
| `compute.workdir` | string | `/var/lib/platformd/compute` | The directory where the `local-qemu` provider keeps its files. Each VM has a directory below it, named after the instance ID. The other providers do not use it. |

Only the `local-qemu` provider uses these keys:

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `compute.arch` | string | the host's architecture | Guest architecture: `x86_64` or `aarch64`. |
| `compute.qemubinary` | string | per `arch` | The QEMU system emulator. |
| `compute.ovmfcode` | string | per `arch` | The UEFI firmware code image. |
| `compute.ovmfcodesecure` | string | per `arch` | The UEFI firmware code image of a Secure Boot VM. |
| `compute.ovmfvars` | string | per `arch` | The template for the UEFI variables. Each VM gets its own copy. |
| `compute.networkbridge` | string | `br-int` | The bridge that the primary network interface of every VM attaches to. |
| `compute.enablekvm` | boolean | `false` | Runs guests with KVM when the guest architecture is the host's and the KVM device can be opened. Otherwise QEMU emulates the CPU. |
| `compute.defaultmemory` | integer | `512` | Memory of a new VM in MB, when the request names none. |
| `compute.defaultcpus` | integer | `1` | Virtual CPUs of a new VM, when the request names none. |
| `compute.migration_listen_address` | string | `0.0.0.0:0` | The `IP:port` where the receiver of a migration listens. Port 0 takes a free port for each receiver. |
| `compute.shared_storage.enabled` | boolean | `false` | Declares that the hosts share the VM disks. Live migration is refused without it. |
| `compute.shared_storage.mount_path` | string | none | The directory where the shared storage is mounted. The receiver of a live migration opens a disk only below it. |

[Configuration](#4-configuration) lists the firmware defaults of each
architecture. [VM migration](#vm-migration) explains the last three keys.

The cloud providers read the keys below. Each needs a binary built with its tag
([Cloud providers are compiled out by default](#3-cloud-providers-are-compiled-out-by-default)).
A key marked "required" has no default, and the provider does not start without
it. [cloud-providers.md](cloud-providers.md#configuration) has an example.

AWS (build tag `awscompute`):

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `compute.aws.region` | string | required | The region where instances are launched. |
| `compute.aws.ami_id` | string | required | The image to launch. It must be registered with `TpmSupport=v2.0` and boot with UEFI. |
| `compute.aws.instance_type` | string | required | A Nitro instance type that supports NitroTPM. |
| `compute.aws.access_key_id` | string | none | A static access key ID. It is used only together with `secret_access_key`; otherwise the AWS default credential chain applies. |
| `compute.aws.secret_access_key` | string | none | The secret of the static access key. |
| `compute.aws.session_token` | string | none | The session token of temporary credentials. It is used only with the static access key. |
| `compute.aws.endpoint` | string | the region's endpoint | Another EC2 API endpoint. |
| `compute.aws.subnet_id` | string | the AWS default subnet | The subnet of new instances. |
| `compute.aws.security_group_ids` | list of strings | none | The security groups of new instances. |
| `compute.aws.key_name` | string | none | The EC2 key pair for SSH access. |
| `compute.aws.iam_instance_profile` | string | none | The name of the instance profile of new instances. |
| `compute.aws.root_volume_size_gib` | integer | the size in the image | The size in GiB of the volume `/dev/xvda`. It is the root volume only when the image names its root device `/dev/xvda`. |
| `compute.aws.skip_nitro_tpm_assertion` | boolean | `false` | `true` skips the check that the image supports NitroTPM. The guest may then have no TPM, so do not rely on its attestation. |

Google Cloud (build tag `gcpcompute`):

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `compute.gcp.project_id` | string | required | The project where instances are created. |
| `compute.gcp.zone` | string | required | The Compute Engine zone. It is not a network zone of the platform. |
| `compute.gcp.machine_type` | string | required | The machine type of new instances. |
| `compute.gcp.source_image` | string | required | The boot image. It must support Shielded VM. |
| `compute.gcp.network` | string | the project's default network | The VPC network of new instances. |
| `compute.gcp.subnetwork` | string | none | The subnet of new instances. |
| `compute.gcp.credentials_file` | string | none | The path of a service account key file. Without it, the application default credentials apply. |

Azure (build tag `azurecompute`):

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `compute.azure.subscription_id` | string | required | The subscription that holds the VMs. |
| `compute.azure.resource_group` | string | required | The resource group where VMs are created. |
| `compute.azure.location` | string | required | The Azure region. |
| `compute.azure.vm_size` | string | required | The VM size. It must support Trusted Launch. |
| `compute.azure.image_reference` | string | required | The source image, as `publisher:offer:sku:version` or as a resource ID. |
| `compute.azure.tenant_id` | string | none | The tenant that the default Azure credential chain signs in to. |

## GPU assignment

`VMSpec.GPUs` assigns whole GPUs to a VM by PCI address. No API, CLI verb or
SDK call sets it today; it is a library field of `pkg/compute`.

**Admission.** The create is refused when `DisableTPM` is set, when an address
repeats, or when a device:

- has a malformed address, does not exist (`ErrGPUNotFound`), is not a display controller (PCI class
  `0x03`), or is not bound to `vfio-pci`;
- is assigned to another VM (`ErrGPUAssigned`);
- has an option ROM that cannot be disabled again after it is read.

**Manifest.** `Instance.GPUs` holds one `AssignedGPU` per device: its address,
vendor, device and subsystem ids, class, revision, driver, IOMMU group and,
when the ROM is readable, the SHA-256 of the option ROM. `report_status` is
`collected` or `unsupported`.

**Report.** A `GPUAttestor` collects the device's signed report. The default,
`PCIGPUAttestor` (`gpu_spdm.go`), finds the PCI DOE mailboxes, speaks SPDM 1.1
or 1.2, and asks for signed measurements over a fresh 32-byte nonce;
`SetGPUAttestor` replaces it. Before it returns a report it checks the
certificate chain length, the root hash when the chain starts with a
self-signed certificate, that each certificate is signed by the one before it,
that the leaf's key fits the selected algorithm, and the leaf's signature over
the measurement exchange (at SPDM 1.2 also over the negotiation, `vca`). It does
not judge the vendor root: that is for whoever verifies the report.

The report format is `spdm-measurements+json`: `version`, `slot`,
`base_asym_algo`, `base_hash_algo`, `measurement_hash_algo`, and in base64
`vca`, `measurements_request`, `measurements_response` and
`certificate_chain`. The nonce is in `measurements_request`.

`unsupported` means the device has no DOE mailbox, no SPDM on any mailbox, or
no signed measurements on any mailbox. Every other failure refuses the GPU, so
a report that does not verify is never recorded as `unsupported`. The error is
`ErrGPUReportUnavailable` when a mailbox cannot be opened, no common SPDM version
is offered, or the device serves no certificate. Writing to PCI configuration space needs `CAP_SYS_ADMIN`.

**Launch register.** Before anything is provisioned, the inventories (not the
reports) are measured into a register the orchestrator keeps in memory
(`launch_register.go`). It starts as 32 zero bytes and is extended with
`SHA-256(value || digest)` under the event `gpu-inventory`; the digest covers
the canonical JSON of the inventories in address order. `LaunchRecord(ctx, id)`
returns it. It is released when the create fails, when the VM is deleted and
after a migration. `AttestVM` returns the vTPM quote only, not this register.

---

## QEMU package

`pkg/qemu` builds the QEMU command line and runs the process.

**Architecture profiles** (`arch.go`). `Config.Arch` selects one. The machine,
CPU and firmware of the VMs `pkg/compute` starts are in
[Configuration](#4-configuration); compute always uses `qcow2` disks. The
package's own defaults are:

| | x86-64 | aarch64 |
|---|--------|---------|
| Firmware | OVMF, as pflash | `Firmware` (U-Boot) as `-bios`, with no NVRAM file; AAVMF as pflash when `Firmware` is empty and `OVMFCode` is set |
| Disk | AHCI `ide-hd`, `qcow2` | `virtio-blk-pci`, `raw` |
| Boot modes | install, boot, PXE | boot, PXE; install is refused with `ErrUnsupportedBootMode` |

`Config.DiskFormat` and `Config.TPMDevice` override the profile's defaults.
`TestBuildQEMUCommand_X86Golden` pins the x86-64 command line, so a change to
it must be deliberate.

**Acceleration.** KVM is used when `EnableKVM` is set, the guest architecture
is the host's, and `/dev/kvm` opens for reading and writing. Otherwise QEMU
runs under TCG, and one warning names the reason when the device is unusable.
Tests replace the probe through `Config.KVMProbe`.

**UEFI variables.** With `NVRAMFormat` `qcow2`, an existing
`nvram/OVMF_VARS.qcow2` is reused; else an existing raw `nvram/OVMF_VARS.fd` is
converted and kept in place; only a new VM starts from the template. A failed
conversion is an error, and its partial file is removed.

**TPM and PCI devices.** The TPM arguments are added only when the swtpm socket
exists. `Config.VFIODevices` adds one `vfio-pci` device per entry; a malformed
or repeated address or id is refused.

**Secure Boot keys.** `NewSecureBootEnroller` takes a
`SecureBootEnrollerConfig` and needs `PK.crt`, `KEK.crt` and `DB.crt` in
`KeysDir`. `EnrollKeys` writes them to the VM's variables, `ValidateEnrollment`
checks them, and `IsEnrolled` and `GetEnrollmentStatus` report them.

**Test harness.** `pkg/qemu/harness` holds what the callers that boot a VM
share: `StartTPM` and `StopTPM` (state under `<WorkDir>/tpm`, initialised only
when it is empty), `WaitForSerial` and `WaitForSerialAfter` (wait for text in
the serial log), and `DialConsole` with `Expect`, `Send` and `SendLine`. The
`iso` commands, `pkg/diskimage` and the integration suites use it.

The unit tests need neither QEMU nor `qemu-img`; the image steps are replaced
through the `createImage` and `convertImage` seams.

---

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/vtpm/`](../vtpm/) — the virtual TPM a `--tpm` VM gets
- [`docs/attestation/`](../attestation/) — VM and container attestation
- [`docs/sdn/`](../sdn/) — port authentication and the datapath
- [`docs/registry/`](../registry/) — where container images come from
- Deep dives:
  [container-orchestrator.md](container-orchestrator.md),
  [Embedded Podman runtime](#embedded-podman-runtime),
  [swtpm integration](#swtpm-integration),
  [cloud-providers.md](cloud-providers.md), [VM migration](#vm-migration),
  [802.1X network attachment](#8021x-network-attachment),
  [testing.md](testing.md)
