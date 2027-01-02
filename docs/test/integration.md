# Integration Testing Strategy

> **Status: REFERENCE** · Last verified: 2026-12-23
> How the multi-protocol suites in `test/integration/` are built and run: the Makefile's `run-integration-suite` and `build/docker/devcontainer/run-integration-tests.sh`.

Integration tests validate the full stack through public protocols only. Unit tests cover service layer logic; integration tests verify that all protocols expose consistent behavior to users.

## Core Principles

1. **Public Protocols Only** - Never call service layers directly in integration tests
2. **Full Stack Testing** - CLI to platformd to service layer to database
3. **Protocol Parity** - Same test scenarios run against ALL protocols
4. **Real Services** - Run in devcontainer with actual infrastructure

## Why Test Public Protocols (Not Service Layers)

```
Unit Tests:           Service Layer (direct calls)
Integration Tests:    Public APIs (CLI, REST, gRPC, QUIC, MCP, Socket)
```

**Rationale:**
- Unit tests already cover service layer logic with high coverage
- Public APIs call service layers internally, so testing APIs tests the full stack
- Avoids duplicate test coverage
- Tests what users actually interact with
- Validates serialization, transport, and protocol handling

## Public APIs

| Protocol | Transport | Use Case |
|----------|-----------|----------|
| **CLI** | platformctl -> platformd | Human operators, scripts |
| **REST** | HTTP/JSON via platformd | External systems, web clients |
| **gRPC** | Protocol buffers via platformd | High-performance internal services |
| **QUIC** | UDP low-latency | Real-time, mobile clients |
| **MCP** | Model Context Protocol | AI/LLM integration |
| **Unix Socket** | Local IPC | Same-host services |

## Architecture

The code in this section shows the pattern. It is not copied from one suite, and
types and field names differ between suites.

### Command Set Interface Pattern

Every multi-protocol package defines a central interface matching its operations:

```go
// kmsProtocol defines all KMS operations testable across protocols.
type kmsProtocol interface {
    // Lifecycle
    Name() string
    Setup(t *testing.T, ctx context.Context) error
    Teardown(t *testing.T) error

    // Key Management
    GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResponse, error)
    GetKey(ctx context.Context, req *GetKeyRequest) (*GetKeyResponse, error)
    ListKeys(ctx context.Context, req *ListKeysRequest) (*ListKeysResponse, error)
    RotateKey(ctx context.Context, req *RotateKeyRequest) (*RotateKeyResponse, error)
    DeleteKey(ctx context.Context, req *DeleteKeyRequest) (*DeleteKeyResponse, error)

    // Cryptographic Operations
    Encrypt(ctx context.Context, req *EncryptRequest) (*EncryptResponse, error)
    Decrypt(ctx context.Context, req *DecryptRequest) (*DecryptResponse, error)
    Sign(ctx context.Context, req *SignRequest) (*SignResponse, error)
    Verify(ctx context.Context, req *VerifyRequest) (*VerifyResponse, error)
}
```

### Protocol Adapters

Each adapter implements the interface for its protocol:

```go
// CLI Adapter - executes platformctl commands
type cliAdapter struct {
    binaryPath string
    configPath string
}

func (c *cliAdapter) Name() string { return "CLI" }

func (c *cliAdapter) GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResponse, error) {
    args := []string{"kms", "key", "generate",
        "--name", req.Name,
        "--algorithm", req.Algorithm,
        "--output", "json",
    }
    output, err := c.exec(ctx, args...)
    if err != nil {
        return nil, err
    }
    var resp GenerateKeyResponse
    if err := json.Unmarshal(output, &resp); err != nil {
        return nil, err
    }
    return &resp, nil
}

// REST Adapter - calls platformd REST endpoints
type restAdapter struct {
    baseURL    string
    httpClient *http.Client
}

func (r *restAdapter) Name() string { return "REST" }

func (r *restAdapter) GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResponse, error) {
    body, _ := json.Marshal(req)
    httpReq, _ := http.NewRequestWithContext(ctx, "POST", r.baseURL+"/api/v1/kms/keys", bytes.NewReader(body))
    httpReq.Header.Set("Content-Type", "application/json")

    httpResp, err := r.httpClient.Do(httpReq)
    if err != nil {
        return nil, err
    }
    defer httpResp.Body.Close()

    var resp GenerateKeyResponse
    if err := json.NewDecoder(httpResp.Body).Decode(&resp); err != nil {
        return nil, err
    }
    return &resp, nil
}

// gRPC Adapter - calls platformd gRPC services
type grpcAdapter struct {
    conn   *grpc.ClientConn
    client pb.KMSServiceClient
}

func (g *grpcAdapter) Name() string { return "gRPC" }

func (g *grpcAdapter) GenerateKey(ctx context.Context, req *GenerateKeyRequest) (*GenerateKeyResponse, error) {
    pbReq := &pb.GenerateKeyRequest{
        Name:      req.Name,
        Algorithm: req.Algorithm,
    }
    pbResp, err := g.client.GenerateKey(ctx, pbReq)
    if err != nil {
        return nil, err
    }
    return &GenerateKeyResponse{
        KeyID:   pbResp.KeyId,
        Version: pbResp.Version,
    }, nil
}
```

### Multi-Protocol Test Runner

```go
func TestKMSMultiProtocol(t *testing.T) {
    ctx := context.Background()
    protocols := []kmsProtocol{
        &cliAdapter{binaryPath: "/usr/local/bin/platformctl"},
        &restAdapter{baseURL: "https://localhost:8443"},
        &grpcAdapter{endpoint: "localhost:10443"},
        &quicAdapter{endpoint: "localhost:9444"},
        &mcpAdapter{endpoint: "https://localhost:9445"},
        &socketAdapter{path: "/run/platformd.sock"},
    }

    gate := helpers.NewAdapterGate(t, "kms", helpers.AdapterNames(protocols)...)
    for _, protocol := range protocols {
        protocol := protocol
        t.Run(protocol.Name(), func(t *testing.T) {
            gate.RequireSetup(t, protocol.Name(), protocol.Setup(t, ctx))
            runKMSTests(t, protocol)
        })
    }
}

func runKMSTests(t *testing.T, p kmsProtocol) {
    ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
    defer cancel()

    defer p.Teardown(t)

    prefix := p.Name() + "-" + time.Now().Format("20060102150405")

    t.Run("GenerateKey", func(t *testing.T) { testGenerateKey(t, ctx, p, prefix) })
    t.Run("GetKey", func(t *testing.T) { testGetKey(t, ctx, p, prefix) })
    t.Run("EncryptDecrypt", func(t *testing.T) { testEncryptDecrypt(t, ctx, p, prefix) })
    t.Run("SignVerify", func(t *testing.T) { testSignVerify(t, ctx, p, prefix) })
}
```

### Shared Test Scenarios

```go
func testGenerateKey(t *testing.T, ctx context.Context, p kmsProtocol, prefix string) {
    t.Run("AES256GCM", func(t *testing.T) {
        req := &GenerateKeyRequest{
            Name:      prefix + "-aes256",
            Algorithm: "AES-256-GCM",
        }
        resp, err := p.GenerateKey(ctx, req)
        require.NoError(t, err)
        assert.NotEmpty(t, resp.KeyID)
    })

    t.Run("EmptyNameReturnsError", func(t *testing.T) {
        req := &GenerateKeyRequest{Name: "", Algorithm: "AES-256-GCM"}
        _, err := p.GenerateKey(ctx, req)
        require.Error(t, err)
    })
}

func testEncryptDecrypt(t *testing.T, ctx context.Context, p kmsProtocol, prefix string) {
    // Setup: create key
    keyResp, err := p.GenerateKey(ctx, &GenerateKeyRequest{
        Name:      prefix + "-enc-test",
        Algorithm: "AES-256-GCM",
    })
    require.NoError(t, err)

    t.Run("RoundTrip", func(t *testing.T) {
        plaintext := []byte("test data for encryption")

        encResp, err := p.Encrypt(ctx, &EncryptRequest{
            KeyID:     keyResp.KeyID,
            Plaintext: plaintext,
        })
        require.NoError(t, err)
        require.NotEqual(t, plaintext, encResp.Ciphertext)

        decResp, err := p.Decrypt(ctx, &DecryptRequest{
            KeyID:      keyResp.KeyID,
            Ciphertext: encResp.Ciphertext,
            Nonce:      encResp.Nonce,
        })
        require.NoError(t, err)
        assert.Equal(t, plaintext, decResp.Plaintext)
    })

    t.Run("TamperedCiphertextFails", func(t *testing.T) {
        encResp, _ := p.Encrypt(ctx, &EncryptRequest{
            KeyID:     keyResp.KeyID,
            Plaintext: []byte("tamper test"),
        })

        tampered := make([]byte, len(encResp.Ciphertext))
        copy(tampered, encResp.Ciphertext)
        tampered[0] ^= 0xFF

        _, err := p.Decrypt(ctx, &DecryptRequest{
            KeyID:      keyResp.KeyID,
            Ciphertext: tampered,
            Nonce:      encResp.Nonce,
        })
        require.Error(t, err)
    })
}
```

## Protocol Adapter Coverage

These packages under `test/integration/` run their scenarios over all six
protocols (CLI, REST, gRPC, QUIC, MCP and Unix socket):

`attestation`, `bmc`, `ca`, `ceremony`, `cold_start`, `compute`, `container`,
`daemon`, `device`, `dns`, `fido2`, `iam`, `kms`, `luks`, `ntp`,
`objectstorage`, `piv`, `provision`, `proxy`, `pxe`, `registry`, `sdn`,
`secrets`, `tenant`, `tpm`, `vpn`, `vtpm`.

`acme`, `authenticode`, `cli` and `iso` drive the CLI only.

`conformance` runs the provider suite ([docs/public-surface/provider-suite.md](../public-surface/provider-suite.md))
on the shared `platformd`, which is its reference node: with the SDK over gRPC,
and as `platformctl conformance provider` over REST, gRPC, QUIC, MCP and the
Unix socket. It needs every service of `provider.HostingServices` configured.

## Directory Structure

```
test/integration/
├── PACKAGE_X/
│   ├── commands.go           # Central command set interface
│   ├── helpers.go            # Shared test utilities
│   ├── cli_adapter.go        # CLI protocol adapter
│   ├── rest_adapter.go       # REST protocol adapter
│   ├── grpc_adapter.go       # gRPC protocol adapter
│   ├── quic_adapter.go       # QUIC protocol adapter
│   ├── mcp_adapter.go        # MCP protocol adapter
│   ├── unix_adapter.go       # Unix socket adapter (gRPC over UDS)
│   ├── multiprotocol_test.go # Protocol parity tests
│   └── PACKAGE_X_test.go     # Package-specific edge cases
└── e2e/
    ├── README.md
    ├── config.go             # E2E test configuration
    ├── setup.go              # Environment setup
    ├── cleanup.go            # Resource cleanup
    ├── cleanup_test.go
    ├── serial_marker_test.go
    └── e2e_provisioning_test.go
```

The adapter file names vary: some packages keep the SDK-based adapters (gRPC,
REST, QUIC, MCP, Unix) in one `sdk_adapters.go`.

## Test Execution

### Build Tags

The targets build with the Makefile's `TEST_BUILD_TAGS`: `integration`,
`INTEGRATION_CODEC_TAGS` (`codec_msgpack codec_json codec_cbor`),
`INTEGRATION_VECTOR_TAGS` (`vector qrdb_vector`, the `WITH_VECTOR=1` tags) and
the full `BUILD_TAGS` list, which includes any `GO_BUILD_TAGS` passed to `make`
([build-tags.md](../configuration/build-tags.md#go_build_tags)).
`integration` marks a file as needing the devcontainer; the codecs carry the
QUIC wire protocol and the REST/MCP bodies; the vector tags let the embedded
`quicbaas.TestConfig` serve the Vector service.

Never type the tag list by hand. Outside `make`, derive it:

```bash
go vet -tags "integration $(make -s print-build-tags)" ./test/integration/...
```

A hand-written list drops codecs, and the suite then fails with
`no codec available for encoding`.

### Makefile Targets

```makefile
# Run every devcontainer-runnable suite (the runner's `all` keyword)
make integration-test

# Run one leg of it, as one CI matrix job does (see "Legs" below)
make integration-test-leg LEG=2

# Run one suite: integration-test-<key>, where <key> is a TARGET_PACKAGES key
make integration-test-ca
make integration-test-compute
make integration-test-vtpm
make integration-test-daemon
make integration-test-root          # test/integration itself, not its subdirectories
```

Every suite a container can run has a key in the `TARGET_PACKAGES` map of
`build/docker/devcontainer/run-integration-tests.sh` (the runner) and an
`integration-test-<key>` target. `make help` lists the targets. The suites the
runner does not run are listed under [Legs](#legs).

`make integration-test` runs the runner's `ALL_TARGETS` in order, then
`compute`. These keys are left out and run only by their own target:

| Key | Why |
|-----|-----|
| `cold-start`, `barrier-gate` | Need the shared `platformd` not running |
| `bmc` | Needs the vBMC config |
| `diskimage`, `netboot`, `nat64`, `ipsec` | Need inputs built on the host first |
| `testenv-enrollment` | Needs prebuilt ISOs; a slice of `root` |
| `secureboot` | Needs prebuilt FIPS kernel artifacts |
| `lb`, `ipxe-dhcp` | Slices of a suite already in the list |

`tpm` is the last suite on the shared daemon: its Clear case issues
`TPM2_Clear` on the daemon's swtpm, which flushes the SRKs sealing the daemon's
platform-policy key passwords, so no gRPC, QUIC or MCP handshake succeeds after
it. `pxe` then runs on a `platformd` of its own, restarted with the `pxe:`
overlay. `writerclass` follows with no `platformd` running, on a fresh swtpm:
it starts and stops its own (see
[The writerclass suite](#the-writerclass-suite)). `compute` runs last, on a `platformd` started with the `local-qemu`
provider: one orchestrator serves both VMs and containers, and the shared
daemon runs the container orchestrator that the `container` suite needs, which
refuses every VM spec. `compute` skips the package's `TestQEMUOrchestrator`
tests, which drive the orchestrator directly and need no daemon. `compute-vm`
runs them, less the three power-cycle tests (`Start`, `Stop`,
`SuspendResumeReboot`) that `compute-vm-power` runs.

The keys in the runner's `TARGET_NO_DAEMON` map skip the shared `platformd`:
their suites start their own daemon or cluster, or test something that needs
none (`helpers`, `ipxe`, `ipxe-dhcp`, `installer`, `lb`, `e2e`,
`p2p-legacy-removal`, `testenv-enrollment`). `helpers` runs the
integration-tagged tests of the harness library itself; its untagged tests run
in `make test`. So do the untagged tests of the `tenant` suite's CLI adapter
(`cli_exec_test.go`), which need no daemon.

`iso` is split the same way. `runner.go` (the CLI adapter and the process-group
command runner) and `grub_detector.go` carry no build tag, and their tests run
in `make test`. `make integration-test-iso` runs the integration-tagged
`multiprotocol_test.go` against `platformd`. Its `iso customize` takes
`platform-initrd` and `gatewayd` from beside `$TMPDIR/platformctl`, so the
runner's `prepare_iso_customize` builds `platform-initrd`, `gatewayd` and
`platformctl-static` into `$TMPDIR`. `$TMPDIR/platformctl` is a CGO build, and
customize refuses a dynamically linked installer (`DynamicBinaryError`), so
`$TMPDIR/platformctl-static` is the same CLI built with `CGO_ENABLED=0`. The runner
exports its path as `PLATFORMCTL_STATIC_PATH`, and the suite passes it to
customize as `--platformctl-static-binary`. The suite fails, rather than fall
back to the CGO build, when `PLATFORMCTL_STATIC_PATH` is unset or names no file.

The suite's VM tests, `TestISOVMTests` (install Alpine to a disk, then boot
it), run as a target of their own, `iso-vm`: the same package narrowed by
`TARGET_RUN`. `iso` leaves them out through `TARGET_SKIP`. `iso` has a
35-minute timeout and `iso-vm` 55 minutes: the 20-minute install
(`vmInstallTimeout`), the 30-minute boot context and the 2-minute cleanup
margin, plus time to build the Alpine ISO.

The bmc suite's simulator, `bmc/vbmc`, carries no build tag, and its self-tests
run in `make test`.

The `sdn` key runs `./test/integration/sdn/` and
`./test/integration/sdn/mock_bgp/...` with a 15-minute timeout. The load
generators in `sdn/stress` are a separate key, `sdn-stress` (30 minutes): they
keep every CPU busy, and beside the `sdn` package they would starve
ovs-vswitchd, `platformd` and `platformctl`. `sdn-stress` needs no daemon but is
not in `TARGET_NO_DAEMON`, since the daemon-free keys run concurrently and the
generators would starve them too. It runs alone, right after `sdn`.

Under `make integration-test` the daemon-free keys of `ALL_TARGETS` (`helpers`,
`ipxe`, `installer`, `e2e`, `p2p-legacy-removal`) run concurrently. Each writes
its own log under `/tmp/integration-logs/`, and the runner prints that log
whole when the suite ends, so the `-v` output of two suites never interleaves.
The daemon-backed keys then run one at a time, in list order. The run fails if
any suite fails, and the closing summary lists every key with its `PASS` or
`FAIL`.

#### Legs

CI runs the suite as parallel legs, one matrix job each. The runner's
`INTEGRATION_LEGS` splits `ALL_TARGETS`, with `compute`, into legs, and
`leg-<n>` runs leg n as `all` runs the whole: in its own container, with the
same OVS, swtpm and `platformd` bootstrap, its daemon-free keys at once and its
daemon-backed keys one at a time in `ALL_TARGETS` order. Each leg is its own
compose project and network namespace, so the legs keep the fixed listener ports
without colliding.

| Leg | Keys |
|-----|------|
| 1 | `iso-vm` |
| 2 | `compute` |
| 3 | `acme`, `authenticode`, `ca`, `conformance`, `compute-vm`, `writerclass` |
| 4 | `compute-vm-power`, `daemon`, `device`, `dns`, `pxe` |
| 5 | `ceremony`, `cli`, `container`, `sdn`, `vtpm`, `tpm` |
| 6 | `iso`, `piv`, `provision`, `proxy`, `registry`, `secrets`, `tenant`, `vpn` |
| 7 | `helpers`, `ipxe`, `installer`, `e2e`, `p2p-legacy-removal`, `root`, `attestation`, `fido2`, `iam`, `kms`, `luks`, `ntp`, `objectstorage`, `sdn-stress` |

`bash build/docker/devcontainer/run-integration-tests.sh legs` prints
`ALL_TARGETS` and every leg and starts nothing. `pkg/arch/integration_legs_test.go`
fails `make test` when a key is in no leg or in two, a leg holds a key `all`
does not run, or the `integration` job's matrix in `ci.yml` is not the
runner's legs. To add a suite, add its key to `ALL_TARGETS` and to the leg
with the most room; a new leg also needs its number in the matrix.

`bash build/docker/devcontainer/run-integration-tests.sh outside-legs` prints
the targets no leg runs, each with its reason, from the runner's `OUTSIDE_LEGS`.
It exits 1 when a `TARGET_PACKAGES` key is in no leg and not in `OUTSIDE_LEGS`,
or an `OUTSIDE_LEGS` key is in a leg or is no target, and
`pkg/arch/integration_legs_test.go` fails `make test` on it. `lb` and
`ipxe-dhcp` are not listed: they are `-run` slices of packages a leg runs whole.

The legs run in the Dockerfile's `integration-legs` stage
(`make docker-build-it`): the `integration` stage with everything a suite run
compiles already in `/gocache`. The runner's `warm` mode fills that cache with
the tags, `GOFLAGS` and `GOWORK` a run uses, so a leg links its binaries and
test binaries and runs. A package the warm step cannot compile fails in its leg
with its `file:line`. `IT_WARM_CACHE=0` builds the `integration` stage without
the cache, and the suites then compile from an empty `/gocache`. The host needs
no Go toolchain to build the image. `BUILDX_CLIENT_LOAD=1` streams the image to
`docker load` instead of `--load`, for a builder whose node is not the daemon
that runs the suites.

The bring-up waits are bounded polls on a ready condition (`wait-for.sh`). A run
builds `gatewayd` and delegates the cgroup controllers only when it holds
`proxy`. It stages the `iso customize` binaries only when it holds `iso` or
`iso-vm`.

Each suite's package is checked with `go vet` under the run's tags, which
compiles it without running a `TestMain`. A single key is checked before Open
vSwitch, the software TPM or `platformd` starts, so a compile error ends the run
with its `file:line` first. Under `make integration-test` each package is checked
just before its own run: a compile error fails that suite, and the others still
run.

Suites that are kept out of the runner, or need the caller to supply something:

| Directory | Why | How it runs |
|-----------|-----|-------------|
| `secureboot` | `TestFIPSKernelModuleSignatureEnforcement` fails without a prebuilt FIPS kernel, its modules tarball and the module-signing key it was built with, which only the caller supplies through `FIPS_KERNEL_IMAGE`, `FIPS_MODULES_TAR` and `FIPS_MODULE_SIGNING_KEY`. See [secure-boot.md](../firmware/secure-boot.md) | `make integration-test-secureboot` with the three variables set |
| `secureboot/hardware` | Real TPM and efivarfs on the node; disabled unless `TP_HW_TPM`/`TP_HW_EFIVARS` is `1` | `make integration-test-secureboot-hw` on the node |
| `sdn/topology` | The multi-node topology tests start their nodes with docker-compose (`test/integration/sdn/topology/docker-compose.tmpl`), and the devcontainer has neither docker-compose nor a Docker daemon. The `topology` build tag keeps them out of the `sdn` and `sdn-stress` keys' packages; run where docker-compose is missing, they fail with `ErrDockerComposeMissing` | `make integration-test-sdn-topology` on a host with docker-compose |
| `compute-aws` | A Floci emulator compose file, not a suite; the tests are in `pkg/compute/aws` | `make integration-test-compute-aws` on the host |
| `diskimage/userspace` | An arm64 userspace container | `make integration-test-diskimage-userspace` |

These targets include the required build tags.

The runner's `TARGET_ENV` map sets `IPXE_DHCP_ENABLED=1` for `ipxe` and
`ipxe-dhcp`; with it, the suite's `TestMain` starts the platform DHCP server on
loopback at a free UDP port, and the DHCP tests exchange real DISCOVER/OFFER
and REQUEST/ACK with it. Without the variable those tests fail rather than
skip. The iPXE suite's firmware upstream and HTTPS proxy upstream are local
fixture servers, so it needs no outside network.
`integration-test-testenv-enrollment` and `integration-test-e2e` pass
`INTEGRATION_TEST_SERVER_ISO` and `INTEGRATION_TEST_CLIENT_ISO` through when
they are set. Without them the enrollment test runs its framework VM only, and
`TestE2EDeviceProvisioning` validates its infrastructure and stops before
provisioning.

A per-package target must drive the runner, which brings up Open vSwitch, a
software TPM and a real `platformd` before the suite starts. A bare `go test`
has no real services to talk to, whether it runs on the host or inside a
container with no daemon. So a new suite gets a key in the runner's
`TARGET_PACKAGES` map and a target that calls `run-integration-suite`.

The `-local` variants (`integration-test-iam-local` and its siblings) are the
exception. They run on the host against services the caller has already started,
they say so in their help text, and CI does not run them.

`.github/workflows/batch.yml` is a `workflow_dispatch`-only workflow that is
never part of the merge gate and runs none of these suites. It fuzzes every
`Fuzz*` target in 8 shards, runs the `make test-race` package set with
`-count=3` in 4 shards, soaks by looping `make test-race`, and benchmarks the
same package set in 4 shards. Each finding is a log line that starts with
`BATCH-FINDING`.

A per-package target bind-mounts the source tree, and the container runs as
root. Before it exits, the runner hands anything it created in the tree back to
the owning user, taken from `HOST_UID`/`HOST_GID` when the target passes them
and otherwise from the mount point's ownership.

#### The writerclass suite

`test/integration/writerclass` holds what `platformd` does at its start with
the objects its configuration file declares and the API also writes. Each test
writes a configuration file, made from `test/integration/config.yaml` with the
test's own `proxy:`, `sdn.ipam.pools` and `sdn.zones`, starts `platformd` with
it and asserts through the daemon's API over its Unix socket.

| Test | What it holds |
|------|---------------|
| `TestConfigFile_SectionsMakeTheirObjects` | The start makes the proxy pools, proxy routes and address pools that are missing. The daemon serves the operator's own zone and lists its VLAN on the node's bridge |
| `TestConfigFile_WritesNoSecondManager` | A proxy route, a proxy pool and an address pool changed through the API are unchanged after a restart with the same file |
| `TestConfigFile_BuiltinZoneRulesAndOmission` | A built-in zone's rules changed, and an optional built-in zone left out, are served so, both from the file and through the API |
| `TestConsolePeer_AnotherAccountIsRefused` | A process of another account connects to the daemon's Unix socket and is refused the serial console, with no audit record and nothing sent to the controller; the same process under the daemon's own account has the console |

`TestConsolePeer_AnotherAccountIsRefused` starts the daemon in the test process
with its Unix listener alone, before a simulated controller, and uses none of
the runner's variables. It starts its client under another account, so it needs
root and fails without it.

The address pools are in the `quicbaas` IPAM backend, so they are still stored
at the next start. The tests run one at a time on one platform directory: the
node has one TPM, whose keys belong to that directory. The runner's
`prepare_writerclass` empties the directory and sets
`PLATFORM_WRITERCLASS_DIR`, `PLATFORM_WRITERCLASS_BIN` and
`PLATFORM_WRITERCLASS_CONFIG`; without them the suite fails, not skips.

### Environment Variables

The runner gives the shared `platformd` ephemeral loopback ports, not the
defaults below. `choose_platformd_ports` runs right after the binaries build
and takes the REST, gRPC, QUIC (UDP) and MCP ports, and the OVSDB manager's TCP
port, from one call to `test/integration/helpers/freeport`, which holds every
socket until all are bound so the ports are distinct. `start_ovs` adds the
OVSDB port to `ovsdb-server` at runtime (`ovsdb-server/add-remote`), so an
`ovsdb-server` that was already running, such as the devcontainer entrypoint's
on 6640 under `AUTO_START_OVS=true`, listens on it too.

The defaults apply only when a suite runs by hand against a platformd on its
standard ports.

| Variable | Default | Description |
|----------|---------|-------------|
| `OVSDB_ADDRESS` | `tcp:127.0.0.1:6640` | OVSDB manager the `sdn` suite connects to |
| `PLATFORM_REST_ENDPOINT` | `https://localhost:8443` | REST API endpoint |
| `PLATFORM_GRPC_ENDPOINT` | `localhost:10443` | platformd gRPC endpoint |
| `PLATFORM_QUIC_ENDPOINT` | `localhost:9444` | QUIC protocol endpoint |
| `PLATFORM_MCP_ENDPOINT` | `https://localhost:9445` | MCP protocol endpoint (TLS 1.3 only) |
| `PLATFORM_SOCKET_PATH` | `/run/platformd.sock` | Unix socket path for local IPC |
| `PLATFORMCTL_PATH` | `platformctl` (on `PATH`) | CLI binary path |

The shared helpers in `test/integration/helpers/endpoints.go` read the endpoint
variables. Suites with a private namespace (`VTPM_*`, `TENANT_*`, `IAM_*`,
`ATTESTATION_*`) read their own name first and otherwise use the shared helper.
Tests that call `helpers.RequireEndpoint` take no default: an unset variable is
an `*EndpointUnsetError` and a malformed one an `*EndpointInvalidError`.

The credential variables have no default. `helpers.TLSConfigOrInsecure()` and
`helpers.TenantTLSConfig()` panic, naming the variables, when they are unset.
The runner sets them to files in `/tmp/platformd-integration/tls/`:

| Variable | Set by the runner to | Description |
|----------|----------------------|-------------|
| `PLATFORM_CLIENT_CERT`, `PLATFORM_CLIENT_KEY` | `client-bundle.pem` | Harness admin credential, subject `O=system, OU=system` (`helpers.HarnessTenantID`) |
| `PLATFORM_TENANT_CLIENT_CERT`, `PLATFORM_TENANT_CLIENT_KEY` | `tenant-client-bundle.pem` | Harness credential bound to the non-system tenant `harness-tenant`, subject `O=harness-tenant, OU=harness-tenant` (`helpers.ForeignTenantID`) |
| `PLATFORM_CA_CERT` | `ca-bundle.crt` | CA both client credentials chain to |

platformd writes both client bundles on every start
(`pkg/daemon/commands/harness_admin_bundle_integration.go`, `integration` build
only), from the same root admin request through the same issuer. The tenant
bundle differs only in its subject's `O` and `OU`, and it is written first, so a
run that has `client-bundle.pem` always has both. The mTLS transports bind a
caller to the tenant its subject names, so a suite proves a cross-tenant refusal
by dialing with `helpers.TenantTLSConfig()` instead of
`helpers.TLSConfigOrInsecure()`.

The runner sets each listener port once (`PLATFORMD_{REST,GRPC,QUIC,MCP}_PORT`),
passes it to `platformd serve` and builds every exported endpoint from it, so
the daemon and the suites cannot drift apart: to move a port, change that one
variable. `TestRunnerExportsEveryEndpointFromThePortItGivesPlatformd`, part of
the unit suite, fails if a flag goes back to a literal port or if an endpoint
the helpers read is no longer exported from the same variable.

### Running in DevContainer

The integration tests run in a Docker devcontainer with all required
infrastructure.

```bash
# Run all integration tests (including infrastructure setup)
make integration-test

# Run specific package tests
make integration-test-ca
make integration-test-daemon
make integration-test-vtpm
```

The Makefile reads no `VERBOSE` or `TEST` variable. The runner chooses the
`-run` filter per target from its `TARGET_RUN` map.

The runner builds platformd and platformctl, starts the services a suite needs
(OVS, swtpm), runs platformd with the test configuration and removes the test
artifacts.

**Test configuration:**
- `test/integration/config.yaml` configures the shared platformd. Its `dns:`
  section gives platformd an internal CoreDNS server on port 9053 seeded with
  zone `integration.internal.`, so the daemon builds a DNS backend and the dns
  suite reaches real zone storage. DNSSEC and DANE stay off.
  `TestIntegrationConfig_LoadsWithDNSServer` (`pkg/app`) loads the file the way
  platformd does and checks the `dns:` keys strictly.
- The file has no `pxe:` section, so the shared platformd has no PXE backend.
  The `pxe` suite runs on its own daemon: the runner restarts platformd with
  `test/integration/pxe/platformd-pxe.yaml` appended (`prepare_pxe_config`), and
  that overlay's `http-port: 18089` gives its iPXE HTTP server a port apart from
  the `ipxe` suite's 8080.
- The runner removes `/tmp/platformd-integration` before each run, so keys and
  certificates of two runs never mix.

**Every per-package target goes through one canned recipe.** The Makefile's
`run-integration-suite` holds the single `docker run` invocation; a target is

```make
integration-test-<name>: build-devcontainer
	$(call run-integration-suite,<name>)
```

where `<name>` is a key in the runner's `TARGET_PACKAGES` map. **Add a new
target that way rather than calling the runner script directly.** A bare script
call runs the suite on the invoking workstation: the runner `chmod 666`s
`/dev/net/tun` and `/dev/kvm`, `modprobe`s `tun` and `openvswitch`, and
`pkill -9`s any running `swtpm socket`, including one it did not start.

`integration-test-webservice` and `integration-test-ca-quicbaas-adapter` do
not follow this: they test packages under `pkg/`, not a suite under
`test/integration`, so the runner has no key for them.

No target hand-writes its own `docker run` of the runner, because a copy loses
the define's module-cache mount or `GOWORK=off`. `pkg/arch/integrationsuite_test.go`
fails `make test` on any recipe that names the runner outside the define, and on
a define that drops either flag.

`make integration-test` is the one target that does not use the define. It
builds the `integration-legs` stage of `build/docker/devcontainer/Dockerfile` as
`IT_IMAGE` (`IT_PREBUILT=1` runs an image already on the daemon and builds
nothing) and runs the `integration` service of
`build/docker/devcontainer/compose.yaml` under the compose project `IT_PROJECT`.
The service carries the define's flags (privileged, `/dev/net/tun`, an exec
`/tmp`, `GOWORK=off`). Nothing is bind-mounted: the Makefile streams the
checkout into the service, whose entrypoint replaces `/workspace` with it, so
the suites always run the checkout and never the tree the image was built from.
The module cache is in the image and `GOPROXY=off`, so no module is fetched. The
target tears the stack down (`down --volumes --remove-orphans`) from an EXIT
trap, so a failed run, Ctrl-C or a SIGTERM tears it down as well, and it exits
with the suites' status. A run that is killed outright leaves its stack behind
for the reaper described under [CI](#ci).

The service runs on its project's own bridge network, not the host's: it has
no `network_mode` and publishes no `ports:`, so platformd's listeners are
private to the container and two runs on one host never share a port.

### CI

`.github/workflows/ci.yml` is the canonical CI. Its stages are Makefile targets,
and most of them run in the toolchain image through
`scripts/in-toolchain-image.sh`, so a developer and CI run the same thing. It
runs on a pull request to `main`, on the merge queue, on a push to `main`, on a
manual dispatch and on a weekly schedule. A pull request runs a short gate; the merge
queue runs everything else before the change reaches `main` (see
[Which event runs which job](#which-event-runs-which-job)).

| Job | Tier | What it runs |
|-----|------|--------------|
| `preflight` | PR | Lists the changed files, sets the scope of the run and runs the architecture gates |
| `toolchain` | PR | Builds the toolchain image and hands it to the jobs |
| `lint` | PR | `make fmt-check` and `make lint`; `make vuln` when a `go.mod` or `go.sum` changed |
| `unit` | pull | `make test GO_TEST_PKGS=...` on the packages the pull request touches |
| `vet` | queue | `make vet` |
| `lint-gates` | queue | `make lint-gates`, the repository's grep gates |
| `signatures` | PR | Checks the commit signatures |
| `gitleaks` | PR | Scans the pull request's diff for secrets |
| `image` | queue | `make build build-no-web rpi-binaries` |
| `build-go` | docs | `go build ./...`, the `sdk/go` build, `make sdk-consumer-check` and `make test-sdk-go` |
| `sdkjs` | queue | `make test-sdk-js lint-sdk-js typecheck-sdk-js` |
| `race` | queue | `make test-race SHARD=n SHARDS=4`, in 4 shards |
| `coverage` | queue | `make coverage-report`, which holds each package at its minimum (see [Coverage Requirements](#coverage-requirements)) |
| `template-harness` | queue | Tests of the workflow itself |
| `integration-image` | full | Provides the integration image, built with `make docker-build-it` when no image of the same content exists |
| `integration-distribute` | full | Hands that image to the legs |
| `integration` | full | One job per leg: `make integration-test-leg LEG=<n> IT_PREBUILT=1 IT_FOREIGN_BASELINE=1` (see [Legs](#legs)) |
| `fips` | off a PR | `make test-fips SHARD=n SHARDS=4`, in 4 shards |
| `reproducible-build` | off a PR | `scripts/release-assets.sh build` through `scripts/repro-leg.sh`, in 2 legs with another checkout path, user, umask and time zone |
| `reproducible-compare` | off a PR | `scripts/repro-compare.sh` on both legs' files: fails when one differs or names a builder's path, home, user or host |
| `soak` | schedule, dispatch | `make integration-test` in a loop for `SOAK_MINUTES` (30) |

Each test suite has to run in the merge queue, run in the nightly workflow
(`.github/workflows/nightly.yml`), or be on a list with its reason. The lists are
`OUTSIDE_LEGS` in the integration runner, `OUTSIDE` in
`scripts/template-suites.sh`, and `suitesOutside` in
`pkg/arch/suiteplaces_test.go`, which fails `make test` on a suite in none of the
three places and on a list entry that has gone stale. It judges each file, so a
test behind a build tag no run sets is found too.

The tiers:

- **PR**: every pull request.
- **docs**: every pull request except one that changes only documentation (`.md`
  files and `docs/`). A change under `docs/daemon/` or `docs/web/`, which tests
  read, is not documentation-only.
- **pull**: a pull request only, except one that changes only documentation.
- **queue**: every event except a pull request without the `ci:full` label. With
  the label, a pull request that changes only documentation still runs them.
- **full**: the merge queue, `main`, the schedule and a dispatch on `main`, and
  a pull request with the `ci:full` label.

#### Which event runs which job

| Event | Jobs |
|-------|------|
| Pull request | `preflight`, `toolchain`, `lint`, `unit`, `build-go`, `signatures`, `gitleaks` |
| Pull request with `ci:full` | The same, and `vet`, `image`, `lint-gates`, `sdkjs`, `race`, `coverage`, `template-harness`, and the integration jobs when the diff touches an integration path |
| Merge queue | Every job except `unit` and `soak` |
| Push to `main` | Every job except `unit`, `gitleaks` and `soak`; most are skipped when a green merge queue run tested the same commit |
| Schedule, dispatch on `main` | Every job except `unit` and `gitleaks` |

A pull request that changes only `web/` files no Go file names skips its Go jobs.
In the merge queue a job is skipped when a green pull request run of the same
tree already ran it in full. `toolchain` is skipped when the image exists.

Add the `ci:full` label to run the merge queue's jobs before the queue, for
example for a change to the integration suite. The label starts no run; it acts
on the next push.

`unit` tests the changed packages, the packages that depend on them and the
packages whose tests import them, as `scripts/ci-affected.py` selects them. A
change it cannot place, such as one to `go.mod`, the `Makefile` or `.github/`,
selects every package of the root module (`GO_TEST_PKGS=./...`). To test
selected packages the same way:

```bash
make test GO_TEST_PKGS="./pkg/dns/... ./pkg/arch"
```

A package outside the unit suite is left out, and a package that does not exist
fails the target. The passes with other build tags (`test-noopa`,
`test-nokubernetes`, `test-nonbd`) and the tests of the nested `kubernetes/`
module (`test-kube-reader`) run only without `GO_TEST_PKGS`, so `unit` leaves
them out. Shard 0 of `fips` runs all four, and shard 0 of `race` runs
`test-noopa` too.

`CI Gate` (the `ci-gate` job) is the one required check. It reads the results of
the jobs above and passes a skipped job only when the tier allows the skip or a
green run of the same tree covers it. A draft pull request does not pass it.

`.github/workflows/nightly.yml` runs the FIPS shards, the Raspberry Pi image
jobs and the scans of `scans.yml`: `make deps-check`, `make vuln` and
`make security-novuln`.

**Image tag.** `make -s it-image` prints the integration image's name,
`go-trusted-platform-ci-it:<hash>`. The hash covers the inputs of the image
(the Go image, the package indexes, the build stage, the tags and the files it
copies), so runs with the same inputs share one image.

**The stale-stack reaper.** A teardown does not run when its job is killed
outright. `scripts/reap-stale-ci-stacks.sh <prefix> [min-age-seconds]` removes
what such a job left on the Docker host: compose projects and containers whose
name starts with the prefix and that are stopped longer than the minimum age
(11100 seconds by default), and integration images that no container uses and
that are older than `REAP_IMAGE_MIN_AGE` (7200 seconds). `REAP_DRY_RUN=1` prints
what it would remove. It never fails the job that runs it.

#### Memory limits

Every container CI starts for a Makefile stage has a memory limit, with swap set
to the same size, so a container that outgrows it is OOM-killed and its step
fails instead of swapping the host.

`scripts/in-toolchain-image.sh` takes the limit from `IN_IMAGE_MEMORY`
(default `8g`) and passes `--memory` and `--memory-swap`; the `/tmp` tmpfs is
charged to it. It sets `GOMEMLIMIT` in the container from `IN_IMAGE_GOMEMLIMIT`
when that is set.

The script also limits the CPUs of a stage, so one job cannot take every core of
a runner host. It passes `--cpus` with the job's own CPU quota, or the host's
CPU count when the job has none (`IN_IMAGE_CPUS` overrides both), and never more
than `IN_IMAGE_CPUS_MAX` (default 8). `GOMAXPROCS`, which bounds how many
packages compile, link and test at once, is the same number;
`IN_IMAGE_GOMAXPROCS` can lower it, not raise it.

The integration service in `build/docker/devcontainer/compose.yaml` takes
`mem_limit` and `memswap_limit` from the Makefile's `IT_MEMORY` (default `16g`),
which `make integration-test` exports, and the `docker run` in
`run-integration-suite` carries the same limit.

Files in a tmpfs count as the container's memory. Both ways to start the
integration container therefore give `/tmp` a size of 4 GB and set `TMPDIR` and
`GOTMPDIR` to `/var/tmp`, an anonymous volume on the host's disk that
`docker run --rm` and `docker compose run --rm` remove with the container.
`t.TempDir()`, the `go` command's work directory and the programs the runner
builds (`platformd`, `platformctl`, `gatewayd`, `platformctl-static` and
`platform-initrd`) go there. The daemon's state, its logs and its socket stay
below `/tmp`. A test that writes more than 4 GB below `/tmp` fails with "no
space left on device": write large files below `t.TempDir()`.
The ISO suites remove a subtest's own folder and images when the subtest ends,
whether it passes or fails; `ISO_TEST_SKIP_CLEANUP=1` keeps them.

Those containers also run under the host's `ci.slice` cgroup parent, so the host
bounds them together. The Makefile's `CI_CGROUP_PARENT` (default `ci.slice`) is
the one variable: `run-integration-suite` passes `--cgroup-parent` from it,
`make integration-test` exports it to the compose service's `cgroup_parent`
(`${CI_CGROUP_PARENT-ci.slice}`), and `scripts/in-toolchain-image.sh` reads it
from its environment. Set it empty (`make integration-test CI_CGROUP_PARENT=`)
on a host with no `ci.slice`, and no parent is passed.

The sizes CI sets:

| Workflow, job and step | Memory |
|------------------------|--------|
| `ci.yml` `lint`: `make fmt-check` | 4g |
| `ci.yml` `lint`: `make lint` | 16g |
| `ci.yml` `lint`: `make vuln` | 20g |
| `ci.yml` `vet`: `make vet` | 12g |
| `ci.yml` `image`: `make build build-no-web rpi-binaries` | 12g |
| `ci.yml` `build-go`: `go build ./...` | 12g |
| `ci.yml` `build-go`: the `sdk/go` build, consumer check and tests | 8g |
| `ci.yml` `integration` and `soak`: the compose service (`IT_MEMORY`) | 16g |
| `scans.yml`: `make deps-check` | 4g |
| `scans.yml`: `make vuln` | 20g, `GOMEMLIMIT` 18GiB, `GOMAXPROCS` 8 |
| `scans.yml`: `make security-novuln` | 16g, `GOMAXPROCS` 8, `GOSEC_CONCURRENCY=2` |

`race` and `coverage` run on the runner itself, with no container.
`GOSEC_CONCURRENCY` (Makefile, default 4) is how many packages gosec analyzes at
once.

`pkg/arch/cimemory_test.go` fails when a `ci.yml` step that runs
`scripts/in-toolchain-image.sh` sets no `IN_IMAGE_MEMORY`, or one above 16g (20g
for govulncheck); when an integration step's job sets no `IT_MEMORY`; when the
compose integration service lacks `mem_limit` or its `memswap_limit` differs;
and when `run-integration-suite` drops the limit. It fails the same way when a
launch step sets `CI_CGROUP_PARENT` empty or a default of the cgroup parent goes.
It runs the script against a fake `docker` to check the flags it passes and that
it refuses a malformed size or cgroup name.

To run a stage locally as CI does: `make docker-build`, then
`make docker-run CMD='make test'`.

### Foreign-Failure Baseline

A foreign failure (fixed only by an upstream release this repository pins,
and named on an open upstream issue) does not block a merge. Such failures
are listed in `.github/foreign-failures.tsv`, beside CI.

CI sets `IT_FOREIGN_BASELINE=1` in the `integration` job and in each `soak`
iteration. The suites' output still goes to the job log, and is also written to `IT_LOG`. When the suites
pass, nothing else happens. When they fail, `scripts/foreignfailures` decides
the step's result instead:

- It passes only when every failed leaf test is a row of the baseline.
- It fails, naming each one, on a failed leaf the baseline does not list.
- It fails closed on anything it cannot attribute to a listed test: a build
  or compile failure, a panic or timeout, a package that failed with no
  failing test, a target that failed outside go test, or a log without the
  runner's closing summary.

It prints the baseline hits per upstream issue. Rows that did not fail are
reported as a notice; they do not fail the step. `CI Gate` reads the
job's result unchanged.

A local `make integration-test` leaves `IT_FOREIGN_BASELINE` unset, so it
exits with the suites' own status and shows every failure.

The file is tab-separated, with the columns `kind`, `package`, `name`,
`upstream` and `closing_release`:

| Column | Value |
|--------|-------|
| `kind` | `test` (one leaf test) or `job` (one runner target in `ALL_TARGETS`) |
| `package` | the module-relative package, e.g. `test/integration/kms` |
| `name` | the full leaf name, e.g. `TestKMS/gRPC/HMAC`; for `job`, the target |
| `upstream` | the open issue, `repo#number`; several are joined by `+` |
| `closing_release` | the release whose adoption fixes it |

**Adding an entry:**

- Only a foreign class may be listed, with its open upstream issue.
- Add one row per failing leaf, copied exactly from the job log.
- There are no wildcards or patterns, so a new failure can never hide under
  an existing row.
- `go test ./scripts/foreignfailures/` refuses a malformed, incomplete or
  duplicated row.

**Removing an entry:** a row is removed in the PR that adopts its
`closing_release`.

#### The FIPS baseline

The FIPS job (`fips` in `ci.yml` and `nightly.yml`, each four shards of
`make test-fips SHARD=n SHARDS=4`) has its own baseline, the sibling file
`.github/foreign-failures-fips.tsv`. In `ci.yml` it runs on every event except a
pull request, and `CI Gate` needs it there. It is a separate file rather than a
`kind` in the Integration file for three reasons:

- The two jobs fail differently. The Integration suites fail one leaf test
  at a time. Under `GODEBUG=fips140=only`, the Go runtime enforces by panic,
  and a panic kills the whole test binary.
- A FIPS row needs two columns the Integration rows do not: the stack
  `frame` and the panic `message`.
- Each job reads only its own file, and each reader refuses the other
  file's rows. A FIPS row therefore can never excuse an Integration failure,
  and an Integration row can never excuse a FIPS one.

`make test-fips` links the tests with the Go Cryptographic Module the Makefile
pins (`GOFIPS140=$(FIPS_MODULE)`, v1.26.0); `make test-fips FIPS_MODULE=latest`
runs them on the module source of the installed Go release. Both runs always
consult the FIPS baseline. The unit tests' output
also goes to `FIPS_LOG`. When `make test` fails,
`scripts/foreignfailures -job fips` decides the result. A failure is foreign
only when **all** of these hold:

- The panicking test is exactly a row's package and top-level test name.
  There are no wildcards and no subtests.
- Every `panic:` line's message is exactly the row's message.
- The panicking goroutine's stack passes through the row's `frame`, and
  through the listed test function itself.
- That test is its package's only failure, and nothing else in the run
  fails. Another failing test, a build failure, a timeout, a killed binary,
  or a run without go test's closing `FAIL` all gate. So does a plain
  failure of a listed test: `panic` is the only kind.

A recovered panic inside a passing package, such as the deliberate one
`pkg/api/daemon`'s recover-guard test logs, is not a failure.

**The rest of a panicked package still gates.** A panic stops every test
after it in that binary. So, for each attributed package, the checker runs
all of its other top-level tests again:

1. It lists them with `go test -list .`.
2. It runs them by explicit name with `-run '^(A|B|...)$'`, under the same
   `GOFIPS140`/`fips140=only` environment and the same derived build tags.
   A package with too many tests for one exec argument (Linux caps one at
   128 KiB) runs in batches, each pattern under 64 KiB; every batch must pass.
   The checker refuses to run outside `fips140=only`.

The job passes only when that rerun passes and runs every name. No `t.Skip`,
`-short` or build tag is involved. The rerun passes no `-skip` either: the
names `make test`'s `TEST_SKIP` drops, passed in as `-skip-tests`, are left
out of the explicit list, exactly as the run left them out. Each rerun's
output is printed in the job log, with a `rerun:` line for every round.

**A rerun repeats until it settles.** The first panic can hide a second
listed test's panic behind it. When a rerun round fails only by such a
panic, and that panic meets every rule above (exact row, message, frame,
the test's own frame, the round's only failure, and the round finished),
the next round excludes that test as well and runs the rest again. Every
round keeps the same guards: explicit names, every name run, no `-skip`, no
`-short`, the same environment and tags. Any other round failure gates.
The rounds are bounded by the package's number of rows, one per listed test
it can exclude, so the loop cannot spin: a round past that bound gates. A
row first hit in a rerun counts as a hit; a row of a rerun package that no
round hit is reported stale.

The columns are `kind` (always `panic`), `package`, `name`, `upstream`,
`closing_release`, `frame` (a Go function as a stack trace names it, without
its arguments, e.g. `github.com/google/go-tpm/tpm2.(*policySession).Authorize`)
and `message` (last, because it holds spaces). Rows are added and removed as
for the Integration file.

## Test Veths Have One Queue Per End

Every veth pair a test creates gives both ends one tx and one rx queue.
The kernel's default is one queue per possible CPU, and each queue raises its
own uevents when the link is added or removed, so on a host with many CPUs the
veth churn of a suite floods udev.

Create test veths only through `pkg/testenv`:

| Helper | Use |
|--------|-----|
| `testenv.NewVeth(name, peer)` | netlink: `handle.LinkAdd(testenv.NewVeth("v0", "v1"))` |
| `testenv.VethArgs(name, peer)` | ip(8): `exec.Command("ip", testenv.VethArgs("v0", "v1")...)` |
| `testenv.VethNetnsArgs(name, netns, peer, peerNetns)` | ip(8), each end created straight into a namespace |

The ip(8) form is `ip link add name v0 numtxqueues 1 numrxqueues 1 type veth
peer name v1 numtxqueues 1 numrxqueues 1`; the peer needs its own counts,
because the kernel sizes it independently. A shell script that cannot call the
helpers writes that form out in full.

`pkg/arch/vethguard_test.go` (run by `make test`) enforces it: it fails on a
netlink `Veth` literal with `PeerName`, a `netlink.NewVeth` call, or an
`ip ... type veth` in any `_test.go` file, any Go file under `test/` or
`pkg/testenv/`, or any shell script under `test/`, `scripts/` or `build/`
that does not pin both ends. Product code creates no veths and is out of scope.

## Protocol Parity Assertions

Integration tests must verify identical behavior across all protocols. The code
below shows the pattern:

```go
func TestProtocolParity(t *testing.T) {
    protocols := getAllProtocols()

    // Generate key via each protocol
    results := make(map[string]*GenerateKeyResponse)
    for _, p := range protocols {
        resp, err := p.GenerateKey(ctx, &GenerateKeyRequest{
            Name:      "parity-test",
            Algorithm: "AES-256-GCM",
        })
        require.NoError(t, err, "Protocol: %s", p.Name())
        results[p.Name()] = resp
    }

    // Verify all responses have same structure
    var reference *GenerateKeyResponse
    for name, resp := range results {
        if reference == nil {
            reference = resp
            continue
        }
        assert.NotEmpty(t, resp.KeyID, "Protocol %s: KeyID empty", name)
        assert.NotZero(t, resp.Version, "Protocol %s: Version zero", name)
    }
}
```

## Error Handling Consistency

Each protocol adapter must translate errors to typed errors. The code below
shows the pattern:

```go
// Typed errors for consistent handling
type ErrKeyNotFound struct{ KeyID string }
func (e ErrKeyNotFound) Error() string { return "key not found: " + e.KeyID }

type ErrInvalidInput struct{ Field, Message string }
func (e ErrInvalidInput) Error() string { return e.Field + ": " + e.Message }

type ErrPermissionDenied struct{ Operation string }
func (e ErrPermissionDenied) Error() string { return "permission denied: " + e.Operation }

// REST adapter error translation
func (r *restAdapter) translateError(resp *http.Response) error {
    var apiErr struct {
        Code    int    `json:"code"`
        Message string `json:"message"`
    }
    json.NewDecoder(resp.Body).Decode(&apiErr)

    switch resp.StatusCode {
    case 404:
        return ErrKeyNotFound{KeyID: apiErr.Message}
    case 400:
        return ErrInvalidInput{Message: apiErr.Message}
    case 403:
        return ErrPermissionDenied{Operation: apiErr.Message}
    default:
        return fmt.Errorf("api error: %d %s", resp.StatusCode, apiErr.Message)
    }
}

// gRPC adapter error translation
func (g *grpcAdapter) translateError(err error) error {
    st, ok := status.FromError(err)
    if !ok {
        return err
    }
    switch st.Code() {
    case codes.NotFound:
        return ErrKeyNotFound{KeyID: st.Message()}
    case codes.InvalidArgument:
        return ErrInvalidInput{Message: st.Message()}
    case codes.PermissionDenied:
        return ErrPermissionDenied{Operation: st.Message()}
    default:
        return err
    }
}
```

## Test Categories

### Happy Path Tests
- CRUD operations succeed with valid input
- Round-trip data integrity (encrypt/decrypt, sign/verify)
- Pagination and filtering work correctly

### Error Handling Tests
- Invalid input returns appropriate errors
- Missing resources return not-found errors
- Permission failures are caught and reported

### Edge Case Tests
- Empty strings, nil inputs
- Maximum size limits
- Unicode and special characters
- Concurrent operations

### Protocol-Specific Tests
- CLI output formatting
- REST status codes and headers
- gRPC metadata and streaming
- QUIC connection handling

## Coverage Requirements

`make coverage-report` holds the statement coverage of each unit-tested package:
at least `COVERAGE_PKG_MIN` (90%), or the package's floor in
`.github/coverage-floors.tsv` when it is not there yet. A floor only rises:
`make coverage-floors` raises it to what the last run measured and drops it once
the package reaches the minimum. The run fails on a package below its floor and
on a floor of a package that no longer exists. The total of all packages holds
`COVERAGE_THRESHOLD` (80%).

The table holds the targets for the suites, which CI does not measure:

| Category | Target |
|----------|--------|
| Protocol adapters | 90%+ |
| Command interface | 100% |
| Error translation | 100% |
| Happy path scenarios | 100% |
| Error scenarios | 90%+ |

## An Unreachable Transport Is a Failure, Not a Skip

A multi-protocol suite exists to prove that every transport reaches the same
service and gets the same answer. A `Setup` that fails has proved nothing about
that transport, so it must not be reported as a skip: a skipped subtest does not
fail its parent, so a daemon that never started and a transport that passed
would produce the same summary line.

Two helpers in `test/integration/helpers` carry this:

- `helpers.RequireAdapterSetup(t, suite, transport, err)` fails the test when a
  single adapter's `Setup` returns an error, naming the transport and the
  endpoint it dialled so a reader can tell a broken adapter from a broken
  product.
- `helpers.NewAdapterGate(t, suite, transports...)` returns a gate whose
  `RequireSetup` does the same inside a loop and additionally counts the
  transports that executed. The gate fails the suite from the parent test's
  cleanup if **no** transport ran, so a suite cannot degrade to zero adapters
  and still report success.

Environment guards fail as well. A suite whose prerequisite (a TPM, OVS, swtpm, a
configured daemon section) is missing fails; where a suite checks the
prerequisite itself, the failure is a typed error naming it and how to provide
it. The runner starts OVS and swtpm for every target, so in a `make` run such a
failure means that bring-up failed, and the runner has already printed a warning
saying so. For `integration-test-vtpm` a swtpm that does not start ends the run.

A few tests outside the multi-protocol loops do skip: ones that need root, a user
cache directory or the host's packet filter tables, a helper test that runs only
as a child process, and single cases of the `device` and `vpn` suites whose
prerequisite an adapter or the daemon does not offer.

That swtpm is the daemon's TPM: `test/integration/config.yaml` and
`test/integration/barrier_gate/config.yaml` set `tpm.device` to
`/tmp/swtpm/swtpm.sock`, the socket `start_swtpm` serves, with only the SHA-256
PCR bank active. The integration container is privileged and sees the host's
`/dev/tpmrm0`, so a config naming that device would run `platformd` on the
host's own TPM. `TestIntegrationConfig_TPMIsHarnessSwtpm` in `pkg/app` holds both
configs to the runner's socket, and holds the embedded quicbaas server's
`seal.tpm2.device` to it as well ([daemon configuration](../daemon/configuration.md)).

The harness swtpm is provisioned like shipped hardware: it has an endorsement
key and an EK certificate before `platformd` first opens it. `start_swtpm`
calls `provision_swtpm_state` (`build/docker/devcontainer/swtpm-provision.sh`),
which runs `swtpm_setup --createek --create-ek-cert`. The RSA 2048 EK is
persisted at `0x81010001`, the `tpm.ek.handle` both configs name. Its
certificate, issued by a `swtpm_localca` CA created under `/tmp/swtpm/localca`,
is written to NV index `0x01C00002`, the `tpm.ek.cert-handle` both configs name,
so every transport's EK certificate call reads it from NV
(`TestIntegrationConfig_EKCertIsTheSwtpmNVIndex`). If `swtpm_setup` or
`swtpm_localca` is missing, or provisioning fails, the runner stops with a
`FATAL` message instead of starting the daemons on a TPM without an EK.

`TestIntegrationConfig_EKCertificateAtHarnessIndex` in `pkg/app` also holds
both configs to the index the provisioning script writes, read from the
script's `swtpm_setup` flags.

A bring-up failure ends the run for the same reason. When `platformd` does not
start, the runner aborts before any suite runs rather than handing the suites endpoints nothing is listening on.

## A Missing Surface Is Declared by Type, Never by Error Text

A subtest whose operation has no endpoint on a transport fails with the
declared gap's own text, naming the transport and operation; it is never
skipped. The gap must be *declared* by type. A suite never searches error
text for a phrase, so a 404, a mistyped CLI flag, a timeout or a failed handshake cannot read as "not
built yet".

`test/integration/helpers/surface` is the one place that decision is made:

- An adapter whose transport has no endpoint for an operation returns
  `surface.ErrNoSurface{Transport, Operation, Reason}`. `Reason` optionally
  names where the gap is recorded.
- `surface.IsNotImplemented(err)` is true only for an `ErrNoSurface` anywhere in
  the chain (`errors.As`) or a gRPC status with `codes.Unimplemented`.
- `surface.RequireImplemented(t, err)` fails the test on exactly that, with the
  gap's text, and leaves every other error to the caller, which fails with its
  text or asserts it as an expected refusal.
- `surface.IsDeclaredRefusal(err, sentinels...)` recognises a deployment gap
  the daemon declares with a sentinel (for example
  `daemon.ErrFIDO2NotConfigured`), either in the chain or carried across the
  wire as that sentinel's exact text. The match comes from the sentinel value,
  so renaming or retiring a sentinel breaks the build rather than widening the
  match. The fido2, piv and luks suites assert their backend sentinels as the
  expected refusal this way.

Do not add a phrase list to a suite. If a transport lacks an operation, make
its adapter return `ErrNoSurface`. If the server refuses for a deployment
reason, match its sentinel with `IsDeclaredRefusal`.

An upstream defect in the pinned go-quicbaas SDK is declared with
`helpers.DeclaredGap` (`test/integration/helpers/declaredgap.go`), which names
the go-quicbaas issue that fixes it. The subtest asserts the typed refusal
(`Unserved`: the embedded transport's `UnknownMethodError`; `Mistyped`: its
`InvalidRequestTypeError`) or the recorded behaviour (`Defect`), then returns
before its success path. When a pin bump carries the fix, the assertion fails
with the issue's name; deleting the gap check restores the success path. The
declared gaps are the variables in `declaredgap.go`.

`helpers.KnownGap` (`knowngap.go`) does the same for a fixed table of methods,
`helpers.KnownGaps`, that the embedded transport does not route. It applies only
to the adapters that reach that transport, and a listed call that succeeds fails
the test, so the row is deleted. It recognises the gap by the transport's
`unknown method: <method>` text for a listed method.

The `TestFactory_SDKClient_*` unit tests in `pkg/storage/quicbaas` drive the
platform SDK client over the factory's embedded SDK, and `checkUnserved` and
`checkMistyped` in `factory_test.go` assert the same typed refusals.

## Best Practices

1. **Unique Test Data** - Use timestamp prefixes to avoid collisions
2. **Cleanup After Tests** - Delete created resources in teardown
3. **Context Timeouts** - Always use contexts with deadlines
4. **Parallel Safety** - Use unique names for parallel test runs
5. **Never Skip an Unreachable Transport** - A transport whose `Setup` fails has
   not been tested. Fail with `helpers.RequireAdapterSetup` or
   `AdapterGate.RequireSetup`, never `t.Skip` (see the section above)
6. **Recognise a Gap Only by Its Typed Declaration** - `surface.RequireImplemented`
   or a server sentinel through `surface.IsDeclaredRefusal`, never a match on
   error text (see the section above)
7. **Assert Behavior, Not Implementation** - Test outcomes, not internals
