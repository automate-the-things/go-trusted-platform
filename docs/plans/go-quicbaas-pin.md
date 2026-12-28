# go-quicbaas pin move: measured against v0.16.2-alpha

Issue #3354. SPEC row: maintenance (dependency currency).

This note is read-only. `go.mod` on main still pins
`github.com/jeremyhahn/go-quicbaas` and `.../sdk/go` at `v0.12.0-alpha`, and
no pin-move PR is open from this work. Adopting `v0.16.2-alpha` is tracked by
#3035.

## How it was measured

- A copy of main (`git archive` of `docs: threat model (#3153)`) had both
  go-quicbaas modules moved with
  `go get github.com/jeremyhahn/go-quicbaas@v0.16.2-alpha github.com/jeremyhahn/go-quicbaas/sdk/go@v0.16.2-alpha`.
- `go build` and `go vet` were run with the Makefile's `BUILD_TAGS`
  (`iam rest quic mcp cluster gms_pure_go opa nbd`).
- `go build` stops at the first broken packages and never type-checks their
  dependents. So every first-party package, tests included, was also
  type-checked from source with `golang.org/x/tools/go/packages`, which keeps
  going past a broken import. With the same check, main at `v0.12.0-alpha`
  has 0 type errors. Every number below comes from the `v0.16.2-alpha` copy.
- The `kubernetes/` module does not depend on go-quicbaas. The `sdk/go` module
  gets go-quicbaas only through the root module, so it moves with the root.

## What the move drags in

go-quicbaas `v0.16.2-alpha` raises the minimum version of most first-party
modules. Under minimal version selection, gtp cannot take the new
go-quicbaas without them:

| Module | main | with v0.16.2-alpha |
|---|---|---|
| go-xkms, go-xkms/sdk/go, go-xkms/xkey | v0.17.0-alpha | v0.49.1-alpha |
| go-qrdb, go-qrdb/sdk/go | v0.19.0-alpha | v0.30.1-alpha |
| go-quicraft | v0.13.1-alpha | v0.15.0-alpha |
| go-auth | v0.2.0-alpha | v0.4.0-alpha |
| go-enclave | v0.5.0-alpha | v0.6.1-alpha |
| go-codec | v1.4.0 | v1.5.1-alpha |
| go-libsignal | v0.2.0-alpha | v0.3.1-alpha |
| go-frost | v0.3.0-alpha | v0.3.1-alpha |
| go-blockstore | (none) | v0.4.0-alpha |

In total, 143 module versions change, including grpc v1.83.2 → v1.85.0,
etcd api v3.6 → v3.7 and new veraison CoRIM/COSE dependencies. go-codec drops
from a release to an `-alpha` tag. The go-xkms jump (32 minor versions) is
the largest part of the move.

## What breaks

`go build` fails in 12 packages, and `go vet` fails in 5 more on test files
alone. Those failures keep 104 of the 320 first-party packages from compiling
(39 under `pkg/webservice`, plus every `cmd/*` binary). The full type check
finds **721 distinct errors in 120 files across 36 directories**: 191 in
non-test code and 530 in tests.

### By directory

| Directory | non-test errors | test errors | files |
|---|---|---|---|
| `pkg/webservice/v1/rest/iam` | 34 | 80 | 8 |
| `pkg/compute/container` | 8 | 96 | 14 |
| `pkg/api/daemon` | 19 | 80 | 23 |
| `pkg/cli/commands/kms` | 0 | 65 | 1 |
| `pkg/platform` | 2 | 32 | 3 |
| `pkg/firstboot` | 14 | 16 | 5 |
| `pkg/app` | 17 | 12 | 10 |
| `internal/quicbaas` | 2 | 23 | 4 |
| `pkg/initrd` | 11 | 13 | 6 |
| `pkg/webservice/v1/router` | 0 | 23 | 2 |
| `pkg/tenant` | 0 | 18 | 2 |
| `pkg/webservice/v1/middleware/iam` | 7 | 6 | 3 |
| `pkg/app/backends` | 8 | 4 | 3 |
| `internal/xkms` | 0 | 12 | 1 |
| `pkg/api/tpmsrk` | 5 | 6 | 2 |
| `pkg/api/tpmek` | 5 | 4 | 2 |
| `pkg/config/secrets` | 2 | 6 | 3 |
| `pkg/webservice/v1/webauthn` | 0 | 8 | 1 |
| `pkg/api/tpmclear` | 2 | 6 | 2 |
| `pkg/common` | 2 | 3 | 2 |
| `pkg/daemon/commands` | 2 | 2 | 2 |
| `pkg/storage/quicbaas` | 2 | 1 | 2 |
| `pkg/vpn/agent` | 1 | 2 | 2 |
| `pkg/vtpm` | 3 | 0 | 1 |
| `pkg/storage/luks` | 2 | 1 | 2 |
| `pkg/appservices` | 1 | 2 | 3 |
| `pkg/acme/storage/quicbaas` | 0 | 3 | 1 |
| `pkg/platform/system` | 1 | 1 | 2 |
| `pkg/webservice/v1` | 0 | 2 | 1 |
| `pkg/tpmowner` | 2 | 0 | 1 |
| `internal/ca` | 0 | 1 | 1 |
| `pkg/webservice/v1/system` | 0 | 1 | 1 |
| `pkg/ca/quicbaas` | 1 | 0 | 1 |
| `pkg/boot/commands` | 1 | 0 | 1 |
| `pkg/sdn/gateway/secrets` | 1 | 0 | 1 |
| `pkg/auth` | 0 | 1 | 1 |

### By cause (largest first)

1. **IAM groups removed from the SDK** (`go-quicbaas/sdk/go/client/iam`):
   `Group`, `GroupClient`, `Create/List/UpdateGroupRequest`,
   `ListGroupsResponse`, `ListMembersResponse`, `User.Groups` and
   `quicbaassdk.IAMGroupClient` no longer exist, and `TenantClient` gains
   `Provision`. About 200 errors, mostly in `pkg/webservice/v1/rest/iam`,
   `pkg/api/daemon` (`iam_service.go`), `pkg/webservice/v1/middleware/iam`
   and `pkg/tenant`. **This is a feature change, not a rename.** The group
   REST/gRPC surface has no SDK backing at this tag, and the
   stack has no IAM groups (company ruling 2023): the group API is dropped
   (`docs/plans/2735.md`, slice `iam-group-verbs-removed`).
2. **Secrets client widened** (`SecretsClient.GetWithBytes`): 93 errors, all
   in test mocks (`pkg/cli/commands/kms`, `pkg/api/daemon`, ...).
   Mechanical.
3. **go-xkms TPM interface widened** (`TrustedPlatformModule.IAKCertificate`,
   `IAKAttributes`, `PlatformSRKAttributes`; `PlatformSRKConfig.SRKAuth`
   gone; `tpm2.Config.EncryptSession` gone): about 85 errors, mostly in test
   mocks (`pkg/platform`, `pkg/firstboot`, `pkg/initrd`, `pkg/api/tpm*`).
   Mostly mechanical.
4. **Passwords became `*types.SecretValue`** (go-xkms `pkg/types`; go-qrdb
   `secret.NewSecretValue` now also returns an error): about 60 errors in
   `pkg/api/tpmek`, `pkg/api/tpmsrk`, `pkg/api/tpmclear`, `pkg/tpmowner`,
   `pkg/config/secrets` and `pkg/sdn/gateway/secrets`. Each call site needs
   a new error path, and secret-handling code needs care.
5. **`KeyAttributes.PlatformPolicy` and seal policy removed**
   (`KeyAttributes.PlatformPolicy`, `SealOptions.TPMPolicy`,
   `xkmssdk.TPMSealPolicy`, `SecurityService.Seal`, `quicbaas.SealClient`):
   about 90 errors in `pkg/common`, `pkg/storage/luks`, `pkg/vtpm`,
   `internal/quicbaas` and `pkg/api/tpmek`. This needs a design choice: how
   gtp binds key and seal policy to platform PCRs without the field.
6. **Container orchestration API** (`go-quicbaas/sdk/go/orchestration`:
   `HostTPM` widened, `ContainerSpec.ExpectedPCRs`, `PCRMismatchError`,
   `Agents`, `CordonNode`, and the `NewTPMAttestingRuntime` arity): about 70
   errors, most of them in `pkg/compute/container` tests. This is the container
   admission seam (#2735).
7. **Smaller seams:** WebAuthn/FIDO2 (`BeginAddCredential`,
   `AnswerCredentialChallenge`, `AssertWithOptions`, the `pkg/vpn/agent`
   FIDO2 assertor), ACME (`ACMERestServicer`, `HealthHandler`,
   `ACMECertificateEntity.ID`, `NewACMEXKMSTPMAdapter` arity,
   `ACMEVerifyHTTP01` now takes a `validation.Client`, not a
   `*net.Resolver`), `CAIdentity.KeystoreType`, `GetDedupStats(ctx, tenant)`,
   `ServiceBackend.SignerStore`, `luks.TPMOpener*`, and `platformtoken`
   `RequireAnyScope`/`HasRole`.

### Size

- Mechanical, about 1–2 days of work: causes 2 and 3, and most of 6 and 7.
  These are mostly test mocks gaining methods.
- Careful, about 2–3 days of work: cause 4 (secret type and new error paths
  in TPM provisioning code), and the non-test parts of 6 and 7.
- Causes 1 (IAM groups, dropped by company ruling 2023) and 5 (platform and
  seal policy, which needs a decision before code). Together they are about 290 of the 721 errors, and neither
  has a like-for-like replacement at this tag.

Altogether this is one Complex row, about 5–7 days of work and several
slices. It is not a pin bump. It also changes public behaviour (the IAM
group endpoints), so it needs SPEC and docs updates.

## Intermediate move or one move after go-quicbaas #3027?

**Recommendation: do not move to v0.16.2-alpha as a step. Make one move to
the first go-quicbaas release after go-quicbaas #3027.**

- Most of the breakage comes from the go-xkms (0.17 → 0.49) and go-qrdb
  (0.19 → 0.30) jumps that go-quicbaas drags in, not from go-quicbaas's own
  code. go-quicbaas#3338 (open) moves go-quicbaas's go-xkms pin again
  (docs/plans/1095.md: the go-xkms symbols row #1095 needs are in
  `v0.67.0-alpha`). The release after #3027 will therefore move go-xkms
  further, through the same TPM, secret and key-attribute types that causes
  3–5 change here. A step to `v0.16.2-alpha` would rewrite those call sites
  twice.
- The two decision items (IAM groups, platform and seal policy) must be
  settled whichever tag gtp moves to. Settling them against
  `v0.16.2-alpha` risks a second answer when the later tag reshapes the
  same surface.
- A step pays off only if the release candidate needs something that exists
  in `v0.16.2-alpha` and cannot wait for the post-#3027 release (for
  example, the HMAC key fix go-quicbaas#1782 that `docs/web/api.md`
  waits on, if that tag carries it). This note does not confirm which of
  those fixes `v0.16.2-alpha` contains.
- Work that is cheap either way and does not need the new pin can start now
  on main: settle the two decision items with the owner, and fold the
  mechanical mock churn into a shared fake per interface
  (`TrustedPlatformModule`, `SecretsClient`, `HostTPM`, `TenantClient`).
  Then the next interface change costs one file instead of 10–20.
