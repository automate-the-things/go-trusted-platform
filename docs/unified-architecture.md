# Stack Architecture

> **Status: REFERENCE** · Last verified: 2026-12-09
> The whole stack go-trusted-platform is built on: what each project is for, how each is consumed (embedded in-process or remote over a transport), and how the system scales. Identifiers outside this repository belong to the project named beside them; each project's own page is linked below.

go-trusted-platform is the top of a stack of libraries. Each project is a library and framework for the one above it. One process can hold the whole stack, or the heavy layers can run as their own clusters that the layer above reaches over the network. This page shows both shapes and says which is built today.

## The stack

```mermaid
flowchart TB
    subgraph clients["Clients and keys"]
        direction LR
        ctl["platformctl · web UI · sdk/go"]
        xkey["xkey<br/>desktop security key"]
        phone["xkey-android<br/>phone as HSM"]
    end

    subgraph L5["Layer 5: go-trusted-platform"]
        tp["platformd · gatewayd · platform-initrd · pxeboot<br/>provisioning, attestation, SDN, DNS, policy, fleet"]
    end

    subgraph L4["Layer 4: go-quicbaas"]
        qb["backend as a service: composes go-qrdb and go-xkms,<br/>IAM, OAuth2/OIDC, object storage, orchestration, messaging"]
    end

    subgraph L3["Layer 3: go-xkms"]
        xk["keys, CA, ACME, attestation verifier,<br/>FIDO2, PIV, PKCS#11, TPM 2.0, cloud KMS"]
    end

    subgraph L2["Layer 2: go-qrdb"]
        qr["database and cluster engine:<br/>KV, MVCC, SQL, vectors, barrier, tenants"]
    end

    subgraph L1["Layer 1: go-quicraft"]
        raft["multi-group Raft over QUIC"]
    end

    subgraph L0["Layer 0: libraries"]
        direction LR
        enc["go-enclave<br/>locked memory"]
        luks["go-luks2<br/>LUKS2 volumes"]
    end

    subgraph hw["Hardware roots"]
        direction LR
        tpm["TPM 2.0"]
        tfw["trusted-firmware<br/>AVR / MCU devices"]
        imx["trusted-imx95<br/>HSM board"]
        se["FIDO2 · PIV · PKCS#11 tokens"]
    end

    ctl --> tp
    xkey -->|"SDK: REST, gRPC, QUIC, MCP, Unix"| xk
    xkey -->|"CA bundle fetch"| tp
    phone <-->|"Noise XX over BLE, USB AOA, TCP"| xkey

    tp -->|"embedded or remote SDK"| qb
    tp --> luks
    tp -->|"trusted-firmware/sdk/go"| tfw
    tp --> tpm
    qb -->|"composes in-process"| xk
    qb -->|"embeds the engine"| qr
    qb -->|"trusted-firmware/sdk/go"| tfw
    xk -->|"embedded node or remote datastore"| qr
    xk --> luks
    xk --> enc
    xk --> tpm
    xk --> se
    imx -.->|"runs xkmsd (planned protocol)"| xk
    qr --> raft
    qr --> enc
    raft --> enc
    luks --> enc
```

Solid arrows are imports or connections that exist on `main` today. The dotted arrow is planned.

## What each project is for

| Project | Focus | Consumed by | Embedded today | Remote today | Planned |
|---|---|---|---|---|---|
| [go-enclave](https://github.com/automate-the-things/go-enclave/blob/main/docs/stack/architecture.md) | Locked, guarded memory for keys and secrets; sealed envelopes; TEE detection (TPM, TrustZone, SEV-SNP, TDX backends) | go-luks2, go-quicraft, go-qrdb, go-xkms, go-quicbaas | Yes: a Go library | No: it has no binary and no network surface | Key providers move to go-xkms |
| [go-luks2](https://github.com/automate-the-things/go-luks2/blob/main/docs/volumes/architecture.md#place-in-the-stack) | Pure-Go LUKS2 disk encryption, cryptsetup-compatible | go-xkms (`pkg/luks`), xkey, go-trusted-platform (`pkg/firstboot`, `pkg/installer`, `pkg/storage/luks`) | Yes: `pkg/luks2` | No: `cmd/luks2` is a local CLI | — |
| [go-quicraft](https://github.com/automate-the-things/go-quicraft/blob/main/docs/multi-group-host/architecture.md#place-in-the-stack) | Multi-group Raft consensus; peers talk over QUIC with mutual TLS; encrypted WAL | go-qrdb only | Yes: `NewHost` | Peer-to-peer Raft traffic only; no client API | P2P control plane (proposed) |
| [go-qrdb](https://github.com/automate-the-things/go-qrdb/blob/main/docs/01-architecture.md#the-stack) | The database and cluster engine of every layer: KV, MVCC, transactions, SQL, vectors, barrier, tenants | go-xkms, go-quicbaas | Yes: `sdk/go/node`, the embedded transport, and the `ServiceModule` seam a higher layer mounts its services on | Yes: `qrdbd`, standalone or a Raft cluster | Strict tenant isolation (in progress) |
| [go-xkms](https://github.com/automate-the-things/go-xkms/blob/main/docs/architecture/overview.md#the-stack) | All hardware and cloud crypto: KMS, CA, ACME, attestation, FIDO2, PIV, SSH, PKCS#11 | go-quicbaas (embedded), xkey and the PKCS#11 module (remote) | Yes: `sdk.NewEmbedded`, and the `xkms` ServiceModule on a host's qrdb node | Yes: `xkmsd`, alone or as a Raft cluster | go-quicbaas using a dedicated xkms cluster as its key backend (no SPEC row yet) |
| [go-quicbaas](https://github.com/automate-the-things/go-quicbaas/blob/main/docs/composition/architecture.md#the-stack) | The backend as a service: composes go-qrdb and go-xkms and adds IAM, OAuth2/OIDC, object storage, orchestration, messaging, the service plane | go-trusted-platform | Yes: `quicbaas.NewServer` inside `platformd` (the default) | Yes: `quicbaasd`; `platformd` connects with `quicbaas.transport` | Service plane rows move in from this repository |
| go-trusted-platform (this repository) | Provisioning, node and workload attestation, SDN and the edge gateway, DNS, policy, tenancy, fleet operations | Operators, `platformctl`, the web UI, `sdk/go` | — | `platformd` serves gRPC, REST, QUIC, MCP, Unix socket and the web UI | The peer-to-peer network ([p2p](p2p/README.md), [dht](dht/00-README.md)) |
| [trusted-firmware](https://github.com/automate-the-things/trusted-firmware/blob/main/docs/stack/architecture.md) | Secure firmware for microcontrollers (AVR first): secure boot, DICE identity, the device wire protocol and its host SDK | go-trusted-platform (`pkg/firmware/avr/attestation`), go-quicbaas (the AVR key backend) | Host side: `sdk/go`, a Go library with no in-house dependencies | The device itself, over serial, USB CDC or Ethernet | The `xkms` adapter module is built but no program imports it yet |
| [trusted-imx95](https://github.com/automate-the-things/trusted-imx95/blob/main/docs/stack/architecture.md) | The NXP FRDM-IMX95-PRO as a hardware security module: secure world, EdgeLock key handling, the Linux image that runs `xkmsd` | go-xkms (the board runs `xkmsd`), go-trusted-platform (provisions and attests the board) | — | The board is an `xkmsd` node on the network | The device protocol and lifecycle (planned) |
| xkey (`go-xkms/xkey`) | Desktop security key: FIDO2, OATH, PIV, SSH agent, passwords, LUKS | Users | — | Talks to `xkmsd` through the go-xkms SDK; fetches the platform CA bundle with `xkey trust import-platform` | — |
| [xkey-android](https://github.com/automate-the-things/xkey-android/blob/main/docs/stack/architecture.md) | The phone as an HSM: keys in Android Keystore (StrongBox or TEE), confirmed by biometrics | xkey and `xkmsd`'s `phone` backend | — | Noise XX over BLE, USB AOA or TCP | Phone FIDO2 backend, password-vault RPCs (in progress) |

## Embedded and remote

Three seams decide whether a layer runs inside the process above it or as its own service.

| Seam | Embedded | Remote | Where |
|---|---|---|---|
| go-trusted-platform → go-quicbaas | `platformd` builds `quicbaas.NewServer` in its own process (`pkg/storage/quicbaas/embedded_server.go`). The default. | `quicbaas.transport: unix`, `grpc`, `rest` or `quic` with `quicbaas.address` makes `platformd` a client of a separate go-quicbaas deployment (`pkg/storage/quicbaas/config.go`, `client.go`). | Built |
| go-quicbaas → go-qrdb | Each go-quicbaas process runs one go-qrdb node in-process, standalone or as a Raft member. | None, by rule: go-xkms hardware implementations cross into go-qrdb in-process, so go-quicbaas refuses a remote go-qrdb. | Built (embedded only) |
| go-quicbaas → go-xkms | go-xkms backends are composed into go-qrdb's seams at server start (`XKMSCryptoConfig`). | Only SSH keys: `xkms.url` points go-quicbaas at a remote `xkmsd` over REST. | Built; a remote key backend is planned, not built |
| go-xkms → go-qrdb | `xkmsd` hosts one go-qrdb node in-process (`datastore.mode: standalone`), optionally a Raft member. | `datastore.mode: remote` dials an existing go-qrdb cluster over REST or gRPC. | Built |
| Clients → go-xkms | `sdk.NewEmbedded` in the caller's process. | `sdk.NewFromURL` over `unix`, `https`, `grpc`, `quic` or `mcp`; the PKCS#11 module keeps its token state on a remote `xkmsd` by default. | Built |

Every layer serves the same SDK on six transports (embedded, Unix socket, gRPC, QUIC, REST, MCP), so moving a layer out of process changes configuration, not code.

## Deployment shapes

```mermaid
flowchart LR
    subgraph single["Single binary"]
        direction TB
        p1["platformd"]
        q1["go-quicbaas (embedded)"]
        x1["go-xkms (composed in-process)"]
        d1["go-qrdb node (embedded)"]
        p1 --> q1 --> x1
        q1 --> d1
    end

    subgraph scaled["Scaled out"]
        direction TB
        subgraph cp["platformd control plane (Raft)"]
            p2a["platformd"]
            p2b["platformd"]
            p2c["platformd"]
        end
        subgraph qbc["go-quicbaas cluster"]
            q2["quicbaasd x N<br/>each with a go-qrdb node, Raft over QUIC"]
        end
        subgraph xkc["go-xkms cluster"]
            x2["xkmsd x N"]
        end
        subgraph qrc["go-qrdb cluster"]
            d2["qrdbd x N"]
        end
        workers["workers and gatewayd"]
        cp -->|"gRPC / QUIC / REST / Unix"| qbc
        qbc -.->|"planned: remote key backend<br/>(today: SSH keys over REST)"| xkc
        xkc -->|"datastore.mode: remote<br/>REST / gRPC"| qrc
        workers --> cp
    end

    subgraph roots["Hardware roots"]
        direction TB
        tpm["TPM 2.0 in every node"]
        mcu["trusted-firmware devices<br/>serial, USB, Ethernet"]
        hsm["trusted-imx95 HSM boards<br/>(run xkmsd)"]
        tok["FIDO2, PIV, PKCS#11 tokens"]
        ph["xkey + xkey-android phone key"]
    end

    single --- roots
    scaled --- roots
    hsm -.-> xkc
```

- **Single binary.** One `platformd` holds go-quicbaas, which composes go-xkms and embeds a go-qrdb node. Nothing crosses a network inside the stack. For development, tests, small sites and edge nodes. Built.
- **Clustered control plane.** Several `platformd` instances, each with its embedded go-quicbaas and go-qrdb node, form one Raft cluster through go-quicraft over QUIC. For high availability. Built.
- **Dedicated go-quicbaas cluster.** `platformd` runs as a client (`quicbaas.transport: grpc` or `quic`), so the data and crypto tier scales and is upgraded apart from the control plane. Built.
- **Dedicated go-xkms cluster.** `xkmsd` runs as its own cluster for key storage, with its own go-qrdb node per member or a separate go-qrdb cluster behind it (`datastore.mode: remote`). xkey, the PKCS#11 module and any SDK client use it today. go-quicbaas uses it today for SSH keys only; using it as go-quicbaas's key and crypto backend, instead of composing go-xkms in-process, is planned and has no SPEC row yet.
- **trusted-imx95 boards** are `xkmsd` nodes with the keys held by the board's EdgeLock enclave; their device protocol is planned.

Splitting a layer out lets each tier scale on its own hardware: the key tier sits on HSM-backed or TPM-backed hosts with its own quorum and its own upgrade and backup cadence, and the platform control plane stays small.

## Rules that hold in every shape

- One cluster engine and one datastore per deployment: go-qrdb. No layer adds a second database or Raft.
- go-trusted-platform reaches go-xkms and go-qrdb only through the go-quicbaas SDK, even in one process; `pkg/arch/layerguard_test.go` fails the build on a direct import of go-xkms, go-qrdb, go-quicraft or go-truststrap.
- Device-specific code lives in the device's repository; go-xkms defines the backend interfaces and the registry (`RegisterExternalBackend`) a device adapter plugs into.

## This repository's go.mod

| Module | In go.mod as | Reached how |
|--------|--------------|-------------|
| `go-quicbaas/sdk/go` | direct | The runtime path to every lower service, including the `sdk/go/xkms/*` re-exports |
| `go-quicbaas` | direct | `api/proto` types in the daemon services; `pkg/iam` and `pkg/errors` in the workspace and invitation role handlers |
| `go-trusted-platform/sdk/go` | direct (`replace` → `./sdk/go`) | This repository's own Go SDK |
| `trusted-firmware/sdk/go` | direct | AVR attestation (`pkg/firmware/avr/attestation`) |
| `go-luks2` | direct | `pkg/firstboot`, `pkg/boot/commands`, `pkg/installer`, `pkg/storage`, `pkg/app/backends`, `pkg/cli/commands` |
| `go-codec` | direct | `pkg/api/daemon/daemon.go`, `sdk/go/wire/quicwire` |
| `go-xkms`, `go-qrdb`, `go-quicraft`, `go-truststrap`, `go-objstore`, `go-enclave`, `go-frost`, `go-auth` | indirect | Never imported; resolved through the go-quicbaas SDK |

## Barrier Flow

The barrier protects all sensitive data at rest using encryption. The flow from gRPC client to storage:

```
platformctl CLI / gRPC client
    |
    v
BarrierGRPCService (pkg/api/daemon)      -- protobuf <-> SDK type mapping
    |
    v
barrier.Manager (pkg/barrier)            -- local state tracking, validation
    |
    v
quicbaas SDK Security().Barrier()        -- barrier service client
    |
    v
qrdbtransport.BarrierClient             -- transport-agnostic interface
    |
    v
go-qrdb barrier engine                  -- Shamir splitting, AES-GCM encryption
    |
    v
Pebble storage                          -- encrypted data at rest
```

### Initialization

1. `BarrierGRPCService.Init()` receives the gRPC request
2. If `threshold >= 2`, delegates to `barrier.Manager.InitializeShamir()`
3. Manager calls the SDK barrier client's `BarrierInitializeShamir()` (reached via `Security().Barrier()`)
4. go-qrdb generates Shamir shares and encrypts the barrier key
5. Shares are returned through the stack to the gRPC client

### Unseal

1. `BarrierGRPCService.Unseal()` checks `barrier.Config.IsShamir()`
2. Shamir mode: calls `Manager.UnsealWithShare()` for each share
3. Single-key mode: calls `Manager.Unseal()` with the master secret
4. Manager delegates to the SDK barrier client
5. go-qrdb reconstructs the encryption key and unlocks storage

### Seal

1. `BarrierGRPCService.Seal()` delegates to `Manager.Seal()`
2. Manager calls the SDK barrier client's `BarrierSeal()` (reached via `Security().Barrier()`)
3. go-qrdb discards the in-memory encryption key
4. All data access is blocked until next unseal

## Algorithm Flow

Cryptographic operations flow through go-xkms backends:

```
Platform CA / attestation code
    |
    v
go-xkms Backend (software / tpm2 / pkcs11)
    |
    +-- Software: Go stdlib crypto (RSA, ECDSA, Ed25519, AES-GCM)
    |
    +-- TPM2: go-tpm library -> hardware TPM
    |
    +-- PKCS11: PKCS#11 C bindings -> HSM hardware
```

The platform selects backends at startup based on configuration. Multiple backends can coexist (e.g., software for general operations, TPM2 for attestation keys).

## Storage Architecture

Object storage is portable behind a single interface shape, but the platform never imports go-objstore to get there. `pkg/store/object/objstore_adapter.go` wraps the SDK's `quicbaas/sdk/go/client/objectstorage` client and presents it as the `ObjectStorage` interface re-exported from `quicbaas/sdk/go/xkms`, which is the interface the CA expects:

| Data Type | Owning Layer | Platform reaches it via | Backend Options |
|-----------|--------------|-------------------------|-----------------|
| Keys | go-xkms | `Security().KMS()` | File, Memory, TPM NVRAM |
| Certificates | go-xkms certstore | `Security().Certificate()` | File, Memory, object storage |
| Barrier data | go-qrdb (Pebble) | `Security().Barrier()` | Local embedded DB |
| Objects | go-objstore interface shape | `pkg/store/object` adapter over the SDK objectstorage client | Local FS, S3, Azure Blob, GCS |
| Configuration | go-quicbaas | SDK | The go-qrdb node go-quicbaas embeds |
