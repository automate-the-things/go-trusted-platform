# Cloud Compute Providers

> **Status: REFERENCE** · Last verified: 2026-12-27
> The cloud compute providers: build tags, capabilities, attestation and configuration.

The compute module manages TPM-enabled instances on local and cloud backends
behind one `Orchestrator` interface. Each cloud provider is compiled in only
with its build tag, so the default binary links no cloud compute SDK. An
operator compiles a provider in and then selects it in the configuration.

- **Local providers** (always compiled): QEMU/KVM virtual machines with a
  per-VM `swtpm` vTPM, and OCI containers via the container
  orchestrator.
- **Cloud providers** (tag-gated), all implemented against the same factory:
  AWS EC2 **NitroTPM 2.0**, GCP **Shielded VM** (vTPM), and Azure **Trusted
  Launch** (vTPM).

## Architecture: the provider factory

Providers are selected through a registry in `pkg/compute`:

```
pkg/compute/provider.go
  ProviderKind                      // "local-qemu" | "local-container" | "aws" | "gcp" | "azure"
  OrchestratorFactory               // func(ctx, *OrchestratorConfig, *Deps) (Orchestrator, error)
  RegisterOrchestrator(kind, fac)   // called from package init()s
  NewOrchestratorForConfig(...)     // resolver
  ErrComputeProviderNotCompiled     // typed error, names the provider
```

Each backend registers a factory in an `init()`:

| Provider          | Registered from                              | Compiled |
|-------------------|----------------------------------------------|----------|
| `local-qemu`      | `pkg/compute/register_qemu.go`               | always   |
| `local-container` | `pkg/compute/container/register.go`          | always   |
| `aws`             | `pkg/compute/aws/register_awscompute.go`     | `awscompute` tag |
| `gcp`             | `pkg/compute/gcp/register_gcpcompute.go`     | `gcpcompute` tag |
| `azure`           | `pkg/compute/azure/register_azurecompute.go` | `azurecompute` tag |

`NewOrchestratorForConfig` normalizes the configured `provider:` and looks up
the factory. An empty value, `container` and `local` mean `local-container`;
`qemu` and `vm` mean `local-qemu`. A provider with no registered factory returns
`ErrComputeProviderNotCompiled`, never another backend.

`platformd` does this in `newComputeOrchestrator`
(`pkg/daemon/commands/serve.go`), with shared `Deps`: the logger, the host TPM
and the vTPM generator.

### Conditional compilation

Each cloud package has a tagged implementation and a stub. For AWS:

- `//go:build awscompute`: the `AWSOrchestrator`, its `New` factory, and the
  `init()` that registers `ProviderAWS`.
- `//go:build !awscompute`: `stub.go` keeps the package buildable without the
  tag. Its `New` returns `ErrProviderNotCompiled`, and it registers no factory.

The daemon imports each cloud package from a tagged file
(`pkg/daemon/commands/register_awscompute.go`, `register_gcpcompute.go` and
`register_azurecompute.go`).

## Build-tag and Makefile usage

Local compute is always compiled. The cloud providers are off by default:

| Make variable        | Default | Build tag       |
|----------------------|---------|-----------------|
| `WITH_AWS_COMPUTE`   | `0`     | `awscompute`    |
| `WITH_GCP_COMPUTE`   | `0`     | `gcpcompute`    |
| `WITH_AZURE_COMPUTE` | `0`     | `azurecompute`  |

The umbrella `WITH_AWS` is unset by default, and then the individual toggles
decide. `WITH_AWS=1` turns on `WITH_AWS_KMS`, `WITH_OBJSTORE_S3` and
`WITH_AWS_COMPUTE`; `WITH_AWS=0` forces all three off, even a toggle given on
the command line. `WITH_GCP` and `WITH_AZURE` do the same for their provider.

```bash
make build WITH_AWS=1            # KMS + S3 + EC2 NitroTPM compute
make build WITH_AWS_COMPUTE=1    # just the AWS compute orchestrator
```

Use the make variables instead of a hand-written `-tags` list, which would drop
the other tags the build needs.

## AWS (NitroTPM) capability matrix

Capabilities with an EC2 primitive are implemented. The others return the typed
`ErrCapabilityNotSupported`.

| Capability (interface method) | AWS mapping | Status |
|-------------------------------|-------------|--------|
| `Create` | `RunInstances` on a Nitro instance type from a `TpmSupport=v2.0` AMI (UEFI). The AMI is checked via `DescribeImages` before launch, and another AMI fails with `ErrNitroTPMUnsupported`, unless `skip_nitro_tpm_assertion` is set. | Implemented |
| `Start` / `Stop` / `Delete` | `StartInstances` / `StopInstances` / `TerminateInstances` | Implemented |
| `List` / `Get` | `DescribeInstances` (managed-tag filter; client-side `InstanceFilter`) | Implemented |
| `GetState` | `DescribeInstances` → mapped to `InstanceState` | Implemented |
| `Wait` | Polls `DescribeInstances` until stopped/terminated (ticker + `select`, no `time.Sleep`) | Implemented |
| `AttachNetwork` | `AttachNetworkInterface` (portName = ENI ID) at next device index | Implemented |
| `DetachNetwork` | `DetachNetworkInterface` (resolve attachment via `DescribeInstances`) | Implemented |
| `ActivateInstance` | 802.1X OVS port authorization — **no EC2 equivalent** | Not supported (typed) |
| `VMSnapshotter.CreateSnapshot` | `CreateSnapshot` of the instance's EBS root volume | Implemented |
| `VMSnapshotter.DeleteSnapshot` | resolve by tag → `DeleteSnapshot` | Implemented |
| `VMSnapshotter.ListSnapshots` | `DescribeSnapshots` (vm-id tag filter) | Implemented |
| `VMSnapshotter.RestoreSnapshot` | stop → detach root → `CreateVolume` from snapshot → attach → start | Implemented (disk-only; EBS has no memory snapshot) |
| `VMAttester.AttestVM` | `GetInstanceTpmEkPub` → NitroTPM EK identity | Implemented (EK identity) |
| `VMAttester.VerifyVMAttestation` | control-plane PCR-quote verification needs the in-guest AK | Not supported (typed) |

### Capabilities AWS does not support

- **`ActivateInstance`**: 802.1X port authorization is an OVS construct, and the
  `PortPolicy` carries no security-group mapping. Manage instance network access
  with security groups at launch (`security_group_ids`).
- **`VerifyVMAttestation`**: the EC2 control plane cannot read a guest's PCRs or
  use its attestation key.
- **Snapshots** of an instance with no EBS root volume or no availability zone
  also return `ErrCapabilityNotSupported`.

## NitroTPM attestation flow

AWS attestation has two parts:

1. **Endorsement key identity (`AttestVM`)**: the orchestrator calls
   `GetInstanceTpmEkPub` (DER format), checks that the endorsement key parses as
   a PKIX public key and returns a `VMAttestationReport` with that key in
   `AKPublicKey`. The report carries no PCR values and has `Verified: false`. It
   identifies the NitroTPM behind the instance and needs no software in the
   guest.

2. **PCR quote**: a quote requires software inside the instance. That software
   resolves the TPM device with `vtpm.ResolveTPMTarget` (`/dev/tpmrm0`) and
   generates a quote, which `VerifyQuote` in `pkg/attestation/vm` can verify.
   The compute orchestrator takes no part in this step.

```
   control plane                         guest instance
   ─────────────                         ──────────────
   AttestVM ──GetInstanceTpmEkPub──▶ NitroTPM EK (identity)

   pkg/attestation/vm ◀──quote────── software in the guest (/dev/tpmrm0)
   (VerifyQuote)                        vtpm.ResolveTPMTarget
```

## GCP (Shielded VM) capability matrix

Capabilities with a Compute Engine primitive are implemented. The others return
the typed `ErrCapabilityNotSupported`.

| Capability (interface method) | GCP mapping | Status |
|-------------------------------|-------------|--------|
| `Create` | `Instances.Insert` with `ShieldedInstanceConfig{EnableVtpm, EnableIntegrityMonitoring, EnableSecureBoot}` on a UEFI Shielded VM image. The vTPM is requested explicitly at insert; GCE rejects a non-UEFI image. | Implemented |
| `Start` / `Stop` / `Delete` | `Instances.Start` / `Instances.Stop` / `Instances.Delete` (operation waited to completion) | Implemented |
| `List` / `Get` | `Instances.List` (managed-label filter; client-side `InstanceFilter`) / `Instances.Get` | Implemented |
| `GetState` | `Instances.Get` → status string mapped to `InstanceState` | Implemented |
| `Wait` | Polls `Instances.Get` until `STOPPED`/`TERMINATED` (ticker + `select`, no `time.Sleep`) | Implemented |
| `AttachNetwork` / `DetachNetwork` | GCE network interfaces are fixed at instance creation — **no hot NIC-attach primitive** | Not supported (typed) |
| `ActivateInstance` | 802.1X OVS port authorization — **no GCE equivalent** | Not supported (typed) |
| `VMSnapshotter.CreateSnapshot` | `Disks.CreateSnapshot` of the instance's boot disk | Implemented |
| `VMSnapshotter.DeleteSnapshot` | resolve by label → `Snapshots.Delete` | Implemented |
| `VMSnapshotter.ListSnapshots` | `Snapshots.List` (vm-id label filter) | Implemented |
| `VMSnapshotter.RestoreSnapshot` | stop → detach boot disk → `Disks.Insert` from snapshot → attach → start | Implemented (disk-only; no memory snapshot) |
| `VMAttester.AttestVM` | `Instances.GetShieldedInstanceIdentity` → Shielded VM vTPM EK identity (RSA `EncryptionKey.EkPub`, PEM→DER, validated PKIX) | Implemented (EK identity) |
| `VMAttester.VerifyVMAttestation` | control-plane PCR-quote verification needs the in-guest AK | Not supported (typed) |

**Not supported on GCP:** `AttachNetwork` and `DetachNetwork` (a Compute Engine
NIC is bound at instance creation), `ActivateInstance` (an OVS construct) and
`VerifyVMAttestation` (the control plane cannot read a guest's PCRs). A snapshot
of an instance with no boot disk returns the same error.
Attestation is split as on AWS: `AttestVM` returns the endorsement key from
`GetShieldedInstanceIdentity` with `Verified: false`, and a PCR quote needs
software in the guest.

## Azure (Trusted Launch) capability matrix

Capabilities with an Azure primitive are implemented, NIC attach and detach
included. The others return the typed `ErrCapabilityNotSupported`.

| Capability (interface method) | Azure mapping | Status |
|-------------------------------|---------------|--------|
| `Create` | `VirtualMachines.BeginCreateOrUpdate` with `SecurityProfile{SecurityType: TrustedLaunch, UefiSettings{VTpmEnabled, SecureBootEnabled}}`. The vTPM is requested explicitly; Azure rejects a size or image without Trusted Launch. | Implemented |
| `Start` / `Stop` / `Delete` | `BeginStart` / `BeginPowerOff` / `BeginDelete` (poller driven to completion) | Implemented |
| `List` / `Get` | `NewListPager` (managed-tag filter; client-side `InstanceFilter`) / `Get` | Implemented |
| `GetState` | `InstanceView` power state → `InstanceState` | Implemented |
| `Wait` | Polls `InstanceView` until stopped/deallocated (ticker + `select`, no `time.Sleep`) | Implemented |
| `AttachNetwork` | `BeginUpdate` adding a NIC (portName = NIC resource ID) to the VM network profile | Implemented |
| `DetachNetwork` | `BeginUpdate` removing the NIC from the VM network profile | Implemented |
| `ActivateInstance` | 802.1X OVS port authorization — **no Azure equivalent** | Not supported (typed) |
| `VMSnapshotter.CreateSnapshot` | `Snapshots.BeginCreateOrUpdate` (Copy) of the VM's OS managed disk | Implemented |
| `VMSnapshotter.DeleteSnapshot` | resolve by tag → `Snapshots.BeginDelete` | Implemented |
| `VMSnapshotter.ListSnapshots` | `NewListByResourceGroupPager` (vm-id tag filter) | Implemented |
| `VMSnapshotter.RestoreSnapshot` | deallocate → `Disks.BeginCreateOrUpdate` from snapshot → swap OS disk via `BeginUpdate` → start | Implemented (disk-only; no memory snapshot) |
| `VMAttester.AttestVM` | no control-plane vTPM EK / quote API on Azure | Not supported (typed) |
| `VMAttester.VerifyVMAttestation` | control-plane PCR-quote verification needs the in-guest AK | Not supported (typed) |

**Not supported on Azure:** both attester methods, because Azure has no Resource
Manager API that returns a Trusted Launch VM's vTPM endorsement key or a quote,
and `ActivateInstance` (an OVS construct). A snapshot of a VM with no managed OS
disk returns the same error. Attestation of a Trusted Launch VM needs
software in the guest, which reads the vTPM (`vtpm.ResolveTPMTarget`,
`/dev/tpmrm0`) and submits a quote to Microsoft Azure Attestation or to a
verifier built on `pkg/attestation/vm`.

> **Admin credential.** Azure requires an admin credential for an image-based
> VM. The orchestrator generates an ed25519 SSH key for each launch (admin user
> `platform`, password authentication disabled) and discards the private key, so
> nobody can log in with it.

> **Network interface.** The create request names no network interface, and the
> `azure` configuration has no key for one. `AttachNetwork` adds an existing NIC
> to a VM by its resource ID.

## Configuration

Select a provider in the `compute:` section. When unset, the default
container orchestrator is used.

```yaml
compute:
  provider: aws          # local-qemu | local-container | aws | gcp | azure
  aws:
    region: us-east-1
    ami_id: ami-0nitrotpm      # MUST be registered TpmSupport=v2.0, UEFI boot
    instance_type: m5.large    # a Nitro type
    subnet_id: subnet-abc123
    security_group_ids: [sg-abc123]
    key_name: my-keypair
    root_volume_size_gib: 30
    # iam_instance_profile: my-profile
    # credentials are optional; the AWS default chain (IAM role, environment) applies
    # access_key_id: ...
    # secret_access_key: ...
    # session_token: ...
    # endpoint: https://ec2.example.com   # EC2 endpoint override
    # skip_nitro_tpm_assertion: false     # true skips the AMI check; the guest may have no NitroTPM

  gcp:
    project_id: my-project
    zone: us-central1-a
    machine_type: n2-standard-2      # a Shielded-VM-capable machine type
    source_image: projects/debian-cloud/global/images/family/debian-12  # UEFI/Shielded
    # network: projects/my-project/global/networks/default   # optional
    # subnetwork: projects/my-project/regions/us-central1/subnetworks/default
    # credentials_file: /path/sa.json   # optional; the default is ADC

  azure:
    subscription_id: 00000000-0000-0000-0000-000000000000
    resource_group: my-rg
    location: eastus
    vm_size: Standard_D2s_v5          # a Trusted-Launch-capable size
    image_reference: Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest  # publisher:offer:sku:version, or a resource/gallery image ID
    # tenant_id: <aad-tenant>          # optional; the default chain applies
```

If the binary was built without the tag of the configured provider, `platformd`
starts without a compute orchestrator: it logs "Compute orchestrator not
available" with the `ErrComputeProviderNotCompiled` reason, which names the
missing tag, and compute operations fail.

## Testing

[testing.md](testing.md) describes the test tiers, the environment variables and
what the emulator does not cover. Summary:

| Tier | Command | Cloud API | Credentials | Covers |
|------|---------|-----------|-------|--------|
| Faked unit | `make test-pkg PKG=./pkg/compute/<provider>/ WITH_<PROVIDER>_COMPUTE=1` | none (`ec2API`/`gceAPI`/`vmAPI` seam) | none | lifecycle, snapshots, attestation |
| Floci (AWS) | `make integration-test-compute-aws` | real SDK → Floci :4566 | none | AWS EC2 lifecycle only |
| Real AWS | `make integration-test-compute-aws-real` | real AWS | yes | launch, NitroTPM EK, snapshot, delete |
| Real GCP | `make integration-test-compute-gcp-real` | real GCP | yes | launch, Shielded VM EK, snapshot, delete |
| Real Azure | `make integration-test-compute-azure-real` | real Azure | yes | launch, snapshot, delete, `AttestVM` refusal |
| Real (all) | `make integration-test-compute-cloud-real` | all three | yes | the three above |

The real-cloud targets launch billable resources.

## Summary

All three cloud providers implement `compute.Orchestrator`,
`compute.VMSnapshotter` and `compute.VMAttester` through the shared factory.
Snapshots cover disks only, not guest memory. AWS and GCP return the vTPM's
endorsement key from the control plane, and a PCR quote always needs software in
the guest. A capability without a cloud primitive returns the provider's typed
`ErrCapabilityNotSupported`; see each matrix above.
