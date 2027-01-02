# Cloud Compute Testing

> **Status: REFERENCE** · Last verified: 2026-12-27
> How the cloud compute orchestrators are tested: faked-client unit tests, the Floci emulator and real-cloud runs.

The cloud compute orchestrators (`pkg/compute/aws`, `pkg/compute/gcp`,
`pkg/compute/azure`) are tested in three tiers. Each tier trades coverage for
fidelity, and a passing emulator run does not replace a real-cloud run.

| Tier | Build tags | Cloud API | Creds | Surface covered | How to run |
|------|-----------|-----------|-------|-----------------|-----------|
| 1. Faked-client unit | `<provider>compute` | none (fake at the `ec2API` / `gceAPI` / `vmAPI` seam) | none | Lifecycle, disk snapshots, NitroTPM / Shielded VM / Trusted Launch handling, error paths, `ErrCapabilityNotSupported` | `make test-pkg` with the provider switched on |
| 2. Floci emulator | `floci_integration awscompute` | real `aws-sdk-go-v2` → Floci on :4566 | none (dummy `test`/`test`) | **AWS EC2 instance lifecycle only** | `make integration-test-compute-aws` |
| 3. Real cloud | `cloud_integration <provider>compute` | real AWS / GCP / Azure | **real** | Launch, endorsement key (AWS, GCP), snapshots, delete | `make integration-test-compute-<provider>-real` |

## Tier 1 — faked-client unit tests

Every provider fakes its cloud SDK at a narrow interface seam, so the
orchestrator runs with no live cloud calls and no `time.Sleep` (state waits poll
a ticker with `select`). These tests cover snapshot create, restore, list and
delete, retrieval and verification of the NitroTPM and Shielded VM endorsement
key, Azure's Trusted Launch handling, and the capabilities a provider rejects
with `ErrCapabilityNotSupported`.

The provider tags are off by default (`WITH_*_COMPUTE ?= 0`). CI runs these
tests with the tags on through `make test-compute-providers`, which `make
test-race` calls. To run them while you change a provider, turn the provider on
rather than typing a `-tags` list, which drops the codec tags:

```
make test-pkg PKG=./pkg/compute/aws/   WITH_AWS_COMPUTE=1
make test-pkg PKG=./pkg/compute/gcp/   WITH_GCP_COMPUTE=1
make test-pkg PKG=./pkg/compute/azure/ WITH_AZURE_COMPUTE=1
```

## Tier 2 — Floci emulator (AWS EC2 lifecycle, no creds)

[Floci](https://floci.io) ([github.com/floci-io/floci](https://github.com/floci-io/floci))
is an AWS emulator that the AWS SDK reaches through an endpoint URL.
`make integration-test-compute-aws` brings up the `floci/floci:latest` container on
`:4566` via `test/integration/compute-aws/docker-compose.yml`, points the AWS
orchestrator at it through `AWSProviderConfig.Endpoint`, and runs
`TestAWSCompute_Floci` (`pkg/compute/aws/floci_integration_test.go`) through the
`aws-sdk-go-v2` client. That checks the orchestrator's endpoint wiring,
request shapes and lifecycle state mapping over the EC2 wire protocol without a
cloud account.

Lifecycle operations exercised: **Create** (`RunInstances`) → **Get/List**
(`DescribeInstances`, incl. the platform managed-tag filter) → **Stop**
(`StopInstances`) → **Start** (`StartInstances`) → **Delete**
(`TerminateInstances`), asserting each state transition
(running → stopped → running → terminated).

Because Floci's `DescribeImages` does not populate `TpmSupport`, the test sets
`AWSProviderConfig.SkipNitroTPMAssertion = true` to bypass the production
pre-launch NitroTPM check. This flag exists for non-attesting deployments and
emulators; it defaults `false`, so production launches still fail closed unless
the AMI is registered `TpmSupport=v2.0`. When it is `true` the guest is **not**
guaranteed a NitroTPM device and attestation MUST NOT be relied upon.

The test never skips: if `FLOCI_EC2_ENDPOINT` is
unset it uses `http://localhost:4566`; if Floci is unreachable it fails with a
typed `flociUnavailableError` that names the expected container and how to start
it. `FLOCI_EC2_AMI` and `FLOCI_EC2_INSTANCE_TYPE` override the placeholder AMI ID
and the `m5.large` instance type.

### What Floci cannot test

Floci emulates the EC2 **instance lifecycle** only. It does **not** emulate:

- **EBS snapshots** — `CreateSnapshot` / `DescribeSnapshots` are absent (only
  `CreateVolume` / `DescribeVolumes` / `DeleteVolume` exist). The orchestrator's
  `VMSnapshotter` path is therefore **not** covered here.
- **NitroTPM** — no `TpmSupport` on `DescribeImages`, no
  `GetInstanceTpmEkPub`. No endorsement key, no attestation.
- **GCP Compute Engine** — no GCE emulation at all.
- **Azure Virtual Machines** — Floci-Az covers Blob/Queue/Table/Functions only,
  not VMs or Trusted Launch.

Snapshots and attestation for AWS, and everything for GCP/Azure, are validated
by Tier 1 (faked) and Tier 3 (real cloud).

## Tier 3 — real cloud

The real-cloud tests are the only tier that reaches a real AWS NitroTPM and a
real GCP Shielded VM vTPM. On Azure the test launches a Trusted Launch VM and
asserts that `AttestVM` returns `ErrCapabilityNotSupported`, because attestation
there is driven from inside the guest.

The tests provision real, billable resources. Instance `Delete` and snapshot
`DeleteSnapshot` are registered with `t.Cleanup` at creation time, so teardown
runs after an assertion failure too. The tests never skip: with the build tag
present and a required variable missing they fail with a message that names the
required variables. Snapshot restore is covered by Tier 1 only.

| Target | Test | Required env (plus provider credentials) |
|--------|------|------------------------------------------|
| `make integration-test-compute-aws-real` | `TestAWSCompute_RealCloud` | `COMPUTE_AWS_REGION`, `COMPUTE_AWS_AMI` (registered `TpmSupport=v2.0`), `COMPUTE_AWS_INSTANCE_TYPE` (a Nitro type); optional `COMPUTE_AWS_SUBNET`; AWS creds (`AWS_*` / IAM role) |
| `make integration-test-compute-gcp-real` | `TestGCPCompute_RealCloud` | `COMPUTE_GCP_PROJECT`, `COMPUTE_GCP_ZONE`, `COMPUTE_GCP_MACHINE_TYPE` (Shielded-capable), `COMPUTE_GCP_IMAGE` (UEFI/Shielded); optional `COMPUTE_GCP_NETWORK`, `COMPUTE_GCP_SUBNETWORK`, `COMPUTE_GCP_CREDENTIALS`; Google ADC |
| `make integration-test-compute-azure-real` | `TestAzureCompute_RealCloud` | `COMPUTE_AZURE_SUBSCRIPTION`, `COMPUTE_AZURE_RESOURCE_GROUP`, `COMPUTE_AZURE_LOCATION`, `COMPUTE_AZURE_VM_SIZE` (Trusted-Launch-capable), `COMPUTE_AZURE_IMAGE`; optional `COMPUTE_AZURE_TENANT`; Azure default credential chain |
| `make integration-test-compute-cloud-real` | all three | every provider's env + credentials above |

Each test launches an instance, waits for it to reach running (ticker and
`select`, no `time.Sleep`), calls `AttestVM` (on AWS and GCP it retrieves and
verifies the endorsement key), then creates and lists a disk snapshot. Confirm
the cleanup in the provider console afterwards.

`make test-cloud-compute-{aws,gcp,azure}` run the same `cloud_integration`
tests.

## Summary

- **Tier 1 (faked)** checks the orchestrator logic across its full surface, with
  no account and no cost.
- **Tier 2 (Floci)** checks the AWS wire protocol and the lifecycle state
  machine with the real SDK, with no account and no cost. It says nothing about
  snapshots, NitroTPM, GCP or Azure.
- **Tier 3 (real cloud)** checks the endorsement key, snapshots and lifecycle
  against the provider. It needs credentials and costs money.
