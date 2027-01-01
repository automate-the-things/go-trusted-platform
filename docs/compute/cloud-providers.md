# Cloud Compute Providers

> **Status: REFERENCE** · Last verified: 2026-12-31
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

## Instance suitability

This section says which cloud instances can give the evidence that a policy for a
confidential class asks for, and which give only a virtual TPM of the provider.

**The platform does not apply this rule yet.** The backends on this page launch
NitroTPM, Shielded VM and Trusted Launch instances only. None of them asks the
provider for SEV-SNP or TDX, nothing appraises an SEV-SNP report or a TDX quote,
and no manifest names a platform class. The rows `cloud-confidential-class`,
`cloud-node-image`, `sev-snp`, `tdx` and `confidential-node` of
[SPEC.md](../SPEC.md) plan it. The `vm` evidence policy already has the check for
a confidential class, but nothing on the platform supplies the appraised class to
it ([TDX architecture](../tdx/architecture.md#the-confidential-vm-decision)).

The facts about the providers come from the public pages named under each table.
**TBC** marks what no primary source confirmed. Families, sizes and regions
change: read the provider's current page before you choose an instance.

### The rule

| Tier | Condition | What the manifest may say (planned) |
|---|---|---|
| Confidential | The guest obtains a raw SEV-SNP report or TDX quote, and the verifier checks it against AMD's or Intel's chain | Platform class `sev-snp` or `tdx`; the firmware is named as the provider's |
| Measured boot | Only a vTPM quote, or a document signed by the provider | Platform class `provider-vtpm`, endorsed by the provider; it never satisfies a policy that asks for a confidential class |
| Unsuitable | No evidence (no UEFI and vTPM) | Not admitted as a node |

- A token from a provider's attestation service is never evidence for the
  platform's verifier.
- No cloud lets a customer supply the firmware. The first measured stage is
  always the provider's; on Azure it is Microsoft's paravisor (that Azure offers
  no own firmware is TBC). The manifest is to say so in its trust boundary.
- SEV without SNP is not a confidential class. The guest's memory is encrypted,
  but the hypervisor can still read and modify the guest. See the
  [threat model](../confidential-node/threat-model.md#1-tiers).

### AWS instances

| Family | Technology | Evidence in the guest | Own image / firmware | Tier |
|---|---|---|---|---|
| Nitro families with NitroTPM | vTPM, UEFI measured boot | TPM quote; the NitroTPM attestation document under the Nitro attestation PKI. The EK public key comes by API only; no EK certificate found (**TBC**) | Own UEFI image; PCR 0 and 1 are AWS constants. Firmware: no | Measured boot |
| `m6a`, `c6a`, `r6a` with SEV-SNP, in the sizes AWS lists | AMD SEV-SNP (Milan) | Raw report from the guest device, signed by a VLEK that AMD issued to AWS (a VCEK on Dedicated Hosts). NitroTPM can be added and stays outside the SNP boundary (**TBC**: nothing binds it into the report) | Own image. The firmware is AWS's: its source is published, the build is reproducible and the launch measurement can be computed | Confidential |
| AMD SEV without SNP; Intel TDX | Not offered (**TBC**: AWS documents SEV-SNP only) | None | Not applicable | Unsuitable |
| Families that are not on the NitroTPM list, bare-metal sizes, and any instance on AWS Outposts, in a Local Zone or in a Wavelength Zone | No NitroTPM | None | Not applicable | Unsuitable |
| Nitro Enclaves | Hypervisor-isolated enclave, no report signed by the processor vendor | Document signed under the Nitro PKI; debug mode gives all-zero PCRs | Own enclave image | Measured boot (provider-signed) |

SEV-SNP is chosen at launch and cannot be combined with Nitro Enclaves. The `aws`
backend does not launch Nitro Enclaves.

Sources: [SEV-SNP](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html),
[SEV-SNP attestation](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/snp-attestation.html),
[firmware source](https://github.com/aws/uefi),
[NitroTPM requirements](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html),
[NitroTPM attestation document](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-content.html),
[its signing chain](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html),
[NitroTPM endorsement key](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/retrieve-ekpub.html),
[Nitro Enclaves attestation](https://docs.aws.amazon.com/enclaves/latest/user/set-up-attestation.html).

### Google Cloud instances

| Family | Technology | Evidence in the guest | Own image / firmware | Tier |
|---|---|---|---|---|
| Shielded VM | vTPM, measured boot | TPM quote; EK and AK certificates from Google's CA (the field may be empty) | Own image. Firmware: no | Measured boot |
| `n2d`, `c2d`, `c3d`, `c4d`, `g4-standard-48` with AMD SEV (no SNP) | AMD SEV | vTPM quote only, no hardware report | Own image | Measured boot (memory encrypted, not attestable to the vendor) |
| `n2d` (Milan) with SEV-SNP | AMD SEV-SNP | Raw report, VCEK chain to AMD; Google publishes a signed reference measurement of its firmware | Own image; the firmware is Google's | Confidential |
| `c3-standard` (Sapphire Rapids), `c4-standard` (Granite Rapids), `a3-highgpu-1g` (Sapphire Rapids) with TDX | Intel TDX | Raw TD quote, Intel chain; signed reference measurement of the firmware | Own image; the firmware is Google's | Confidential |
| Bare-metal instances, except `a4x` and `c4a` (`a5x` has a vTPM; its Shielded VM support is **TBC**) | No Shielded VM | None | Not applicable | Unsuitable |

The evidence of an attached GPU is not part of these tiers.

Sources: [supported configurations](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations),
[Confidential VM attestation](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation),
[firmware verification](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/verify-firmware),
[Shielded VM](https://docs.cloud.google.com/compute/shielded-vm/docs/shielded-vm),
[bare-metal instances](https://docs.cloud.google.com/compute/docs/instances/bare-metal-instances),
[Shielded VM identity](https://docs.cloud.google.com/compute/docs/reference/rest/v1/instances/getShieldedInstanceIdentity),
[EK and AK CA certificates](https://github.com/google/go-tpm-tools/tree/main/server/ca-certs).

### Azure instances

| Family | Technology | Evidence in the guest | Own image / firmware | Tier |
|---|---|---|---|---|
| Trusted Launch (generation 2) | vTPM, Secure Boot | TPM quote; the AK certificate chains to Microsoft's published Azure Virtual TPM root CA | Own image through the gallery. Firmware: no | Measured boot |
| `DCasv5`, `DCadsv5`, `ECasv5`, `ECadsv5` and their v6 series; `NCCadsH100v5` | AMD SEV-SNP | Raw report read from a vTPM NV index. Its report data is the hash of runtime claims that hold the vTPM's attestation and endorsement public keys. VCEK chain from AMD. The vTPM runs inside the guest, in Microsoft's paravisor | Own image through the gallery, from a generation 2 image definition marked for confidential VMs, or one of Microsoft's qualified images. Own firmware not offered (**TBC**). Microsoft publishes the source of a paravisor, OpenHCL; a contributor to the project states that the build in Azure has some parts that are not published. That its measurement therefore cannot be reproduced from the source is **TBC** | Confidential, with Microsoft's paravisor in the trusted base |
| `DCesv6`, `DCedsv6`, `ECesv6`, `ECedsv6` | Intel TDX (Emerald Rapids) | As above, but the NV index holds a TD report, which is not a signed quote. The guest sends the TD report to the instance metadata service, as Microsoft's attestation tool does, and gets the TD quote back; the quote chains to Intel through a PCK certificate | As above | Confidential, with the same caveat |
| Generation 1 machines and the families without Trusted Launch or a confidential type | No vTPM | None | Not applicable | Unsuitable |

Sources: [confidential VM options](https://learn.microsoft.com/en-us/azure/confidential-computing/virtual-machine-options),
[guest attestation design](https://learn.microsoft.com/en-us/azure/confidential-computing/guest-attestation-confidential-virtual-machines-design),
[vTPM in confidential VMs](https://learn.microsoft.com/en-us/azure/confidential-computing/virtual-tpms-in-azure-confidential-vm),
[custom images for confidential VMs](https://learn.microsoft.com/en-us/azure/confidential-computing/how-to-create-custom-image-confidential-vm),
[OpenHCL](https://openvmm.dev/guide/user_guide/openhcl.html),
[a contributor's statement on the build in Azure](https://github.com/microsoft/openvmm/issues/181#issuecomment-7919279603),
[TD quote request in Microsoft's attestation tool](https://github.com/Azure/cvm-attestation-tools/blob/main/cvm-attestation/src/imds_client.py),
[Trusted Launch](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch),
[Trusted Launch certificates](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-faq#certificates).

### What each shape offers

The table says what the hardware and the provider make possible, not what the
platform uses today.

| Need | AWS SNP | Google SNP | Google TDX | Azure SNP / TDX | An own SEV-SNP host |
|---|---|---|---|---|---|
| Launch evidence signed by the processor vendor's chain | yes (VLEK; VCEK on Dedicated Hosts) | yes (VCEK) | yes | yes (VCEK; for TDX, a quote from the metadata service) | yes (VCEK) |
| A launch register that the hardware or an in-guest vTPM keeps | no | no | yes (TDX runtime registers) | yes (paravisor vTPM, bound in the report) | yes (in-guest vTPM; planned, `in-guest-vtpm`) |
| Reference values for the firmware | reproducible from published source | signed by Google | signed by Google | none published (**TBC**) | the operator's |
| The node image in the vendor-signed measurement | no | no | into runtime registers | into the paravisor vTPM | yes (direct boot; planned, `measured-direct-boot`) |
| Evidence about the physical host | TCB version; on a Dedicated Host also the processor identity (the VCEK is unique to the chip). Shared tenancy: **TBC** whether the report names the processor | **TBC** whether the report names the processor | none | SEV-SNP: **TBC** whether the report names the processor; TDX: none | full |

The planned launch register is `tdx-rtmr` on TDX and `report-bound` on SEV-SNP.
A `report-bound` register is kept by the node agent in the guest, and every
SEV-SNP report binds its head, so it needs no vTPM. It is the planned register
for AWS and Google SEV-SNP instances. On Azure, SPEC.md plans `report-bound` for
SEV-SNP too, and the threat model also lists the paravisor's vTPM as a register,
with the paravisor then in the reported trusted base. A provider's vTPM beside
the guest, such as NitroTPM, is never the launch register of a confidential guest
([threat model](../confidential-node/threat-model.md#3-the-measurement-register-by-platform)).

### What can be proven without a confidential instance

1. The verifier, against recorded evidence: the published fixtures of
   `google/go-sev-guest`, `virtee/sev`, `google/go-tdx-guest` and
   `google/go-tpm-tools`, with the collateral from AMD's key distribution service
   and Intel's provisioning certification service. Whether each file was captured
   on production hardware is **TBC**.
2. Measured boot from end to end (event log, Secure Boot state, unified kernel
   image, IMA, the launch register, key release to a TPM node) on QEMU with OVMF
   and a software TPM. The results are fixtures, not claims about a provider.
3. The planned class `provider-vtpm`, on instances with NitroTPM.

The SEV-SNP and TDX launch paths cannot be emulated: no emulator produces a
report signed by the processor vendor.

### Not verified

- Whether AWS issues an EK certificate for NitroTPM, and whether NitroTPM can be
  bound into an SEV-SNP report.
- Whether AWS offers Intel TDX: its documentation describes SEV-SNP only.
- A list of the Shielded VM machine types: Google's page names only what is
  excluded.
- Whether the measurement of the paravisor build that Azure runs can be reproduced
  from the published source, and whether Azure accepts a customer's firmware.
- Whether a SEV-SNP report names the processor on AWS shared tenancy, on Google
  Cloud or on Azure.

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
