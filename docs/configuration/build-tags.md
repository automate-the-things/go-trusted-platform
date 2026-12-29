# Build Tags Reference

> **Status: REFERENCE** · Last verified: 2026-12-25
> The `WITH_*` Makefile variables and the Go build tags each one adds to `BUILD_TAGS`.

This document describes all build tags used in go-trusted-platform for conditional compilation and feature selection.

## Overview

go-trusted-platform uses build tags to control which features are included in the compiled binary. This allows:

- Optimizing binary size by excluding unused features
- Building for specific deployment scenarios (edge, cloud, enterprise)
- Including optional integrations (cloud providers, HSM, post-quantum crypto)

The `WITH_*` names below are **Makefile variables**, not Go build tags. The
Makefile turns them into the Go tags in `BUILD_TAGS`. Set them on the `make`
command line, and print the resulting list with `make -s print-build-tags`.
The default list is:

```
iam rest quic mcp gms_pure_go opa nbd raft timeseries qrdb_ts kubernetes pkcs8 frost local objstore codec_json codec_msgpack codec_cbor
```

### `GO_BUILD_TAGS`

CI passes extra tags to `make lint`, `build`, `coverage`, `security` and
`integration-test` as `GO_BUILD_TAGS`, space separated. The Makefile appends it to `BUILD_TAGS` after every `WITH_*` append, so every `go build`,
`go test`, `go vet`, `TEST_BUILD_TAGS`, the integration runner and
`print-build-tags` see it. golangci-lint, gosec and govulncheck, which do not
read `BUILD_TAGS`, receive `GO_BUILD_TAGS` alone as `--build-tags`/`-tags`,
comma separated. Empty or unset, it changes nothing.

```
make -s print-build-tags GO_BUILD_TAGS='probe_a probe_b'
# ... codec_cbor probe_a probe_b
```

`make check-go-build-tags`, a prerequisite of `make test`, dry-runs (`make -n`)
each of those targets plus `test` with a probe tag and fails if the tag does
not reach a command.

**Important**: Native go-trusted-platform services (TPM, vTPM, attestation, device, SDN, DNS, etc.) have NO build tags. They are CORE features and are ALWAYS compiled into every build.

## Always-On Tags

`iam rest quic mcp gms_pure_go opa nbd` are in `BUILD_TAGS`
unconditionally; no `WITH_*` variable removes them.

| Tag | Without it |
|---|---|
| `iam` | The IAM service is a stub and startup fails with "IAM service not enabled" |
| `gms_pure_go` | A `CGO_ENABLED=0` build of go-mysql-server does not compile; the tag selects its pure-Go regex package |
| `opa` | The OPA policy engines (`pkg/policy/opa`, `pkg/compute/container`) are stubs that return `ErrOPANotBuilt` |
| `nbd` | The binary holds no NBD code, and a `diskless-nbd` node is refused with `disklessroot.ErrNBDNotBuilt` |

`WITH_REST`, `WITH_QUIC`, `WITH_MCP` and `WITH_IAM` are still declared (default
1), but nothing reads them, so setting them to 0 changes nothing. Dropping one
of these tags means building with `-tags` directly.

## Feature Tags

Feature tags control which go-quicbaas services are included. A
quicbaas feature that rides on a qrdb engine also enables the matching
qrdb tag (qrdb's own tag names), so the engine is compiled in rather
than qrdb's feature-disabled stub: `WITH_TIMESERIES` adds
`timeseries qrdb_ts`, `WITH_VECTOR` adds `vector qrdb_vector`, and
`WITH_RAG` adds `rag qrdb_vector`.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_RAFT` | 1 | Raft consensus for clustering (`raft`) |
| `WITH_TIMESERIES` | 1 | TimeSeries service (`timeseries` + `qrdb_ts`) |
| `WITH_VECTOR` | 0 | Vector database service (`vector` + `qrdb_vector`) |
| `WITH_RAG` | 0 | RAG service (`rag` + `qrdb_vector`; requires `WITH_VECTOR=1`, or make stops with an error) |

A build with the vector tags also needs `quicbaas.vector.enabled: true` before
the embedded server serves the Vector service. Validate refuses that setting in
a build without the tags. Without the service, every call on the platform's SDK
client `Vector()` fails at once with `ErrVectorUnavailable`, whose reason names
the missing build or the disabled setting.

Integration builds (`TEST_BUILD_TAGS`, used by `make integration-test` and every
`make integration-test-<suite>`) always carry `vector qrdb_vector`, and
`quicbaas.TestConfig` enables the service in such a build. The factory's
Vector assertion (`TestFactory_SDKClient_VectorOperations` in
`pkg/storage/quicbaas`) is a unit test: `make test` runs it without the service
and asserts `ErrVectorUnavailable`; `make test-pkg PKG=./pkg/storage/quicbaas/
GO_BUILD_TAGS='vector qrdb_vector'` runs it against a real vector store.

## qrdb Optional Feature Tags

qrdb's optional engines and protocol frontends, OFF by default for the
platform (lean build — the default platform binary contains no SQL
engine, no MySQL/PostgreSQL/etcd wire frontends). The MySQL and
PostgreSQL frontends are engines over qrdb's SQL layer, so enabling
either implies `qrdb_sql`. SQL builds stay CGO-free via the always-on
`gms_pure_go` tag.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_QRDB_SQL` | 0 | qrdb SQL query engine (`qrdb_sql`; pkg/sql over go-mysql-server) |
| `WITH_QRDB_MYSQL` | 0 | MySQL wire frontend (`qrdb_mysql`, implies `qrdb_sql`) |
| `WITH_QRDB_PGSQL` | 0 | PostgreSQL wire frontend (`qrdb_pgsql`, implies `qrdb_sql`) |
| `WITH_QRDB_ETCD` | 0 | etcd v3 gRPC frontend (`qrdb_etcd`) |

## Cloud Provider Tags

Cloud provider tags enable integration with external cloud services. Disabled by default to minimize dependencies.

The three group variables are umbrellas over the per-service variables of
their cloud:

- unset (the default): the per-service variables decide;
- `1`: every per-service variable of the cloud is on;
- `0`: every per-service variable of the cloud is off, even one set on the
  command line (`make build WITH_AWS=0 WITH_AWS_KMS=1` builds no AWS tag).

| Variable | Default | Services |
|-----------|---------|--------|
| `WITH_AWS` | unset | `WITH_AWS_KMS` (`awskms`), `WITH_OBJSTORE_S3` (`awss3`), `WITH_AWS_COMPUTE` (`awscompute`) |
| `WITH_GCP` | unset | `WITH_GCP_KMS` (`gcpkms`), `WITH_OBJSTORE_GCS` (`gcpstorage`), `WITH_GCP_COMPUTE` (`gcpcompute`) |
| `WITH_AZURE` | unset | `WITH_AZURE_KV` (`azurekv`), `WITH_OBJSTORE_AZURE` (`azureblob`), `WITH_AZURE_COMPUTE` (`azurecompute`) |

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_VAULT` | 0 | HashiCorp Vault (`vault`) |

Each per-service variable defaults to 0 and can be set on its own.
`WITH_OBJSTORE_LOCAL` defaults to 1 (`local`), and `objstore` is added whenever
any storage backend is on.

An S3-compatible server has no tag of its own. Build with `WITH_OBJSTORE_S3=1`
and configure go-objstore's `s3` backend with its `endpoint` setting, the
server's URL. Set `forcePathStyle` to `"true"` if the server needs path-style
bucket addresses.

## Security/Crypto Tags

Security tags enable advanced cryptographic features.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_PKCS8` | 1 | PKCS#8 software key storage (`pkcs8`) |
| `WITH_TPM2` | 0 | TPM 2.0 key support (`tpm2`) |
| `WITH_PKCS11` | 0 | PKCS#11 HSM support (`pkcs11`, requires CGO) |
| `WITH_QUANTUM` | 0 | Post-quantum cryptography algorithms (`quantum`) |
| `WITH_FROST` | 1 | FROST threshold signatures, RFC 9591 (`frost`) |
| `WITH_FIPS` | 0 | FIPS 140-3 crypto implementations (`fips`), linked with the Go Cryptographic Module `FIPS_MODULE` pins (default `v1.26.0`, exported as `GOFIPS140`; pair with `GODEBUG=fips140=only`). See [FIPS mode](../fips/engineering.md) |

## Messaging Protocol Tags

Messaging tags control which message broker protocols are included.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_MQTT` | 0 | MQTT over WebSocket (`quicbaas_mqtt`) |
| `WITH_AMQP` | 0 | AMQP over WebSocket (`quicbaas_amqp`) |
| `WITH_STOMP` | 0 | STOMP over WebSocket (`quicbaas_stomp`) |

## Service Embedding

There are no `WITH_QUICBAAS_EMBEDDED` or `WITH_XKMS_EMBEDDED` variables.
Nothing in the Makefile selects embedded or remote services.

## Codec Tags

Codec tags control which serialization formats are included.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_CODEC_JSON` | 1 | JSON codec (`codec_json`) |
| `WITH_CODEC_MSGPACK` | 1 | MessagePack codec (`codec_msgpack`) |
| `WITH_CODEC_CBOR` | 1 | CBOR codec (`codec_cbor`) |
| `WITH_CODEC_YAML` | 0 | YAML codec (`codec_yaml`) |
| `WITH_CODEC_TOML` | 0 | TOML codec (`codec_toml`) |
| `WITH_CODEC_BSON` | 0 | BSON codec (`codec_bson`) |
| `WITH_CODEC_PROTOBUF` | 0 | Protocol Buffers codec (`codec_protobuf`) |

## Cache Tags

Cache tags control additional caching layers.

| Variable | Default | Effect |
|-----------|---------|--------|
| `WITH_L2_REDIS` | 0 | Redis L2 cache (`l2_redis`) |

## Platform-Specific Tags

Platform-specific build tags used by the Makefile.

| Build Tag | Usage | Effect |
|-----------|-------|--------|
| `webui` | `WITH_WEBUI=1` | Embed the web console in `platformd`. No other program gets the tag, and it is not in `BUILD_TAGS`. A build with the tag and no console in `pkg/webserver/embed/dist` does not compile; `make test-webui` tests both cases |
| `desktop` | `make build-desktop` | Build the desktop GUI into `platformctl` (requires Wails v2, CGO and the front end's build output in `cmd/platformctl/frontend/dist`); only `cmd/platformctl` reads it. `WITH_DESKTOP=1` adds the tag to `BUILD_TAGS` |
| `tpm_simulator` | `WITH_TPM_SIMULATOR=1` | Compile go-xkms's in-process TPM simulator in. Development only; it requires CGO, so use `make build-no-web` |
| `kubernetes` | `WITH_KUBERNETES=1` (default; a device or appliance build passes `WITH_KUBERNETES=0` to make, as no make target sets it for them; `make build-gatewayd` drops the tag) | The shared Kubernetes tag ([architecture §10](../kubernetes/architecture.md#10-the-kubernetes-build-tag)): builds the `platformctl kube` group (assess, import, cluster) and `pkg/kubecluster`, the tenant cluster's spec and its three-control-node rule. Without it `platformctl kube` is a stub that fails with a descriptive error and `pkg/kubecluster` is empty. Neither state links a `k8s.io` module into `platformctl` or `platformd`: manifests are read as plain documents, and a live cluster is read by the separate `platformctl-kube-reader` plugin. `kube assess` works; `kube import` and `kube cluster` stop with an error because they are not implemented |
| `key_safety` | **Unavailable** | Would add the `platformctl kms` key-safety command (`pkg/cli/commands/kms/key_safety.go`), but a build with it fails: that file calls `SetKeySafety`, `GetKeySafety`, `ClearKeySafety`, `SafetyCheck` and `SafetyReport` on `KeyManagementServiceClient`, and that interface (`sdk/go/gen/kms_grpc.pb.go`) declares none of them. Do not pass `GO_BUILD_TAGS=key_safety`; no `WITH_*` variable sets it |

Some files are selected by the **absence** of a tag (`!iam`,
`!fips`, `!awscompute`, `!azurecompute`, `!gcpcompute`, `!key_safety`,
`!webui`, `!desktop`, `!kubernetes`, `!opa`, `!nbd`, `!vector`,
`!tpm_simulator`, `!e2e_seed`). A build with the tag never sees them;
`make build-check` compiles every package with the tag set and again with no
tags, so they are still compiled.

Three targets run the unit tests of a build without one default tag.
`make test` runs each of them once:

| Target | Tag dropped | Tests |
|---|---|---|
| `make test-noopa` | `opa` | The OPA engine packages and their consumers |
| `make test-nokubernetes` | `kubernetes` | The stubs of `platformctl kube` and of the node image packages (`./pkg/nodeimage/...`) |
| `make test-nonbd` | `nbd` | The packages that split on the tag; it also compiles `platformctl`, `pxeboot`, `platformd` and `deploy-agent` without it |

## Test-Only Tags

These tags compile test code only, and no `WITH_*` variable sets them. A default
build or test run leaves that code out.

| Build tag | Set by | What it compiles |
|---|---|---|
| `nat64vm` | `make nat64-vm-suite`, for `make integration-test-nat64` | The NAT64 driver and datapath tests in `test/integration/sdn`, which run inside a test VM with the Jool kernel module |
| `eventlog_live` | `make integration-test-diskimage-eventlog` | The tests in `test/integration/diskimage` that boot an image and check its event log against the signed measurement manifest |
| `topology` | `make integration-test-sdn-topology` | The multi-node SDN tests in `test/integration/sdn/topology`; the host needs `docker-compose` |
| `floci_integration` | `make integration-test-compute-aws`, together with `awscompute` | The EC2 lifecycle test in `pkg/compute/aws`, which runs against the Floci emulator |
| `e2e_seed` | No make target | A `platformd` for the console's end-to-end tests: at start it loads host manifests from the directory in `PLATFORMD_ATTESTATION_SEED_DIR` into the attestation store. Never deploy a binary built with it |
| `spike` | No make target; `go run -tags spike ./test/spike/nat64` | A throughput measurement of a NAT64 translator in Go |

## Build Examples

### Default Build (Development)

```bash
make build
# Or, outside make, with the same tag list:
go build -tags "$(make -s print-build-tags)" ./cmd/platformd
```

Never type the tag list by hand: a hand-written list drops the codec tags, and
the binary then fails with `no codec available for encoding`.

### Minimal Build

Turn off the optional features that are on by default:

```bash
make build WITH_RAFT=0 WITH_TIMESERIES=0 WITH_FROST=0
```

`WITH_RAFT=0` drops the embedded QuicBaaS: the Makefile marks raft "required
for embedded QuicBaaS". The test files tagged `//go:build raft` (for example
`pkg/storage/quicbaas/factory_test.go` and
`pkg/api/daemon/app_services_embedded_test.go`) are also left out of a
raft-free build.

### Cloud Deployment (AWS Backend)

```bash
make build WITH_AWS=1
```

### Enterprise Build

Build with all enterprise features including cloud providers and HSM support:

```bash
make build WITH_AWS=1 WITH_GCP=1 WITH_AZURE=1 WITH_VAULT=1 WITH_PKCS11=1 WITH_QUANTUM=1 WITH_L2_REDIS=1
```

### Without MCP (Non-AI Deployments)

The Makefile cannot drop MCP: `mcp` is an always-on tag (see Always-On Tags).

### With Embedded Web Frontend

The console is built in the trusted-platform-console repository. Copy its build
output into `pkg/webserver/embed/dist` first; without `index.html` there the
build stops with an error. Without `WITH_WEBUI=1` the build is headless.

```bash
make build WITH_WEBUI=1
```

## Related Documentation

- [Service Endpoints Configuration](../daemon/configuration.md) - Configure service connections
- [Deployment Modes](../cluster/user.md) - Standalone, cluster, and mixed deployments
- [SDK Integration](../sdk/architecture.md) - Multi-transport support
