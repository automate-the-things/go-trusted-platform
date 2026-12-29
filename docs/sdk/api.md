# Go SDK — API

> **Status: NORMATIVE** · Scope: what `sdk/go` carries, per service and per transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolUnix`, `ProtocolGRPC`,
`ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`, `ProtocolEmbedded`. **Unix is
gRPC over a Unix domain socket**, so gRPC and Unix share a column: both carry
every generated method, streaming included. The other four carry a method only
when their adapter maps it:

| Transport | Where the mapping lives |
|---|---|
| REST | `transport/rest/adapter.go` (`grpcMethodToRESTMap`, `templatedRouteTable`), plus one file per feature beside it (`ldevid.go`, `provisioning.go`, `app_services.go`, `iam.go`, `vpn.go`, ...) |
| QUIC | `transport/quic/adapter.go` (`grpcMethodToOpcodeMap`, `categorySubOpcodeMap`), plus one file per feature beside it (`aaa_ldevid.go`, `aab_*.go`, `aac_app_services.go`, `device.go`, `tpm_quote.go`, ...) |
| MCP | `transport/mcp/adapter.go` (`grpcMethodToMCPToolMap`), plus one file per feature beside it (`app_services.go`, `ldevid.go`, `registry.go`, `vpn.go`, ...) |
| Embedded | `transport/embedded/adapter.go` (`ServiceRegistry`), `dispatch.go` (`register<Service>Handlers`) |

The server side of each transport, with ports, opcodes and authorization, is
[../daemon/api.md](../daemon/api.md).

`ProtocolUnknown` is the zero value. As `PreferredProtocol` or `OnlyProtocol` it
means no preference.

`sdk/go/options.go` holds the defaults. `NewOptions` sets the socket, the timeout
and the message size:

| Constant | Value |
|---|---|
| `DefaultUnixSocket` | `/run/platformd.sock` |
| `DefaultGRPCPort` | `10443` |
| `DefaultRESTPort` | `8443` |
| `DefaultQUICPort` | `9444` |
| `DefaultMCPPort` | `9445` |
| `DefaultTimeout` | 5 seconds |
| `DefaultMaxMessageSize` | 4 MiB |

**The full list of exported names is generated.**
`sdk/go/internal/apisurface/testdata/exported_api.golden` holds every exported
type, function, method, constant and field of every package under `sdk/go`. This
page covers the services and their transports, not each name. Beside the
packages named below, `sdk/go/quotebind` checks that a TPM quote was made for the caller's own TLS
connection,
and `sdk/go/services/{dns,invitation,overlay,proxy,pxe,sdn,tenant,vtpm}` hold the
typed clients of the services of those names.

## 2. Platform services by transport

✅ means the adapter maps the service; per-method coverage lives in the feature
folder's own `api.md`. Where an adapter maps only part of a service and the part
is small, the cell names it.

Streaming RPCs work on gRPC and Unix. One of them also works on the other four
transports: `AttestationService/StreamDeviceVerdicts`, which
`sdk/go/transport/pollstream` serves by long-polling `PollDeviceVerdicts`. Every
other streaming RPC answers `Unimplemented` there.

| Service (`platform.v1`) | `Client` accessor | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|---|
| `PlatformDaemon` | `Daemon()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `TPMService` | `TPM()` | ✅ | ✅ | `Quote`, `VerifyQuote`, `Certify`, `GetCapabilities`, `GetPlatformAttributes`, `ExtendPCR`, `GetEventLog`, `GetRandom`, `MakeCredential`, `ActivateCredential`, `GetAK`; the rest `MISSING — docs/13 G7` | every method, with `Quote` refused (no TLS to bind) and `GetEventLog` without parsed entries, except `Info`, `CreateAK`, `DeleteAK`, `Seal`, `Unseal`, `MakeCredential`, `ActivateCredential`, `DefineNVRAM`, `WriteNVRAM`, `ReadNVRAM` and `UndefineNVRAM`: `MISSING — docs/13 G7` | ✅ |
| `CAService` | `CA()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DeviceService` | `Device()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VTPMService` | `VTPM()` | ✅ | ✅ | `QuoteVTPM`, `SealVTPM`, `UnsealVTPM`, `ExtendVTPMPCR`, `ReadVTPMPCR`; the rest `MISSING — docs/13 G7` | `QuoteVTPM`, `SealVTPM`, `UnsealVTPM`, `ExtendVTPMPCR`, `ReadVTPMPCR`; the rest `MISSING — docs/13 G7` | ✅ |
| `SDNService` | `SDN()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ComputeService` | `Compute()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `BMCService` | `BMC()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `IDevIDService` | `IDevID()` | ✅ | ✅ | ✅ | `CreateLDevID`; the rest `MISSING — docs/13 G7` | ✅ |
| `AttestationService` | `Attestation()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `TenantService` | `Tenant()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `PXEService` | `PXE()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DNSService` | `DNS()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `NTPService` | `NTP()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `VPNService` | `VPN()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `GatewayService` | `Gateway()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProxyService` | `Proxy()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `OverlayService` | `Overlay()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `RegistryService` | `Registry()` | `List`, `Status`, `Inspect`, `Delete`; `Push`, `Pull` `MISSING — docs/13 G7` | ✅ | `MISSING — docs/13 G7` | `List`, `Status`, `Inspect`, `Delete`; `Push`, `Pull` `MISSING — docs/13 G7` | `List`, `Status`, `Inspect`, `Delete`; `Push`, `Pull` `MISSING — docs/13 G7` |
| `ClusterService` | `Cluster()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ConfigDeliveryService` | `ConfigDelivery()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `PlatformIAMService` | `IAM()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `KeyManagementService` | `KMS()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `BarrierService` | `Barrier()` | `MISSING — docs/13 G7` | ✅ | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | ✅ |
| `EABService` | `EAB()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `InvitationService` | `Invitation()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `CacheService` (§3.5) | `Cache()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SchedulerService` (§3.5) | `Scheduler()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `MessagingService` (§3.5) | `Messaging()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ObjectStorageService` (§3.5) | `ObjectStorage()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `SwitchService` | `Switch()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `ProvisioningGateway` | `MISSING — docs/13 G7` | ✅ | ✅ | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| `CeremonyService` | `Ceremony()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `FIDO2Service` | `FIDO2()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `PIVService` | `PIV()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `LUKSService` | `LUKS()` | ✅ | ✅ | ✅ | ✅ | ✅ |
| `DEKManagement` (package `quicbaas.kms.v1`) | `DEK()` | `MISSING — docs/13 G7` | ✅ | ✅ | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |

`ProvisioningGateway` is the one service with no `Client` accessor and no
`sdk/go/services/*` wrapper: build `platformv1.NewProvisioningGatewayClient`
on an adapter's `Connection()`. Most wrappers also take an adapter directly
([engineering.md §2](engineering.md#service-wrapper-constructors)).

## 3. go-quicbaas re-export surface

`Client.QuicBaaS()` returns the raw `quicbaas.Client`, so every go-quicbaas
group is callable through it. A group counts as **re-exported** when
`sdk/go/services/quicbaas.Client` gives it a typed accessor. That is the frontage
platform code and SDK consumers program against.

| go-quicbaas group | Accessor | `services/quicbaas.Client` |
|---|---|---|
| `CoreData()` | `KV()`, `Batch()`, `Transaction()`, `Query()` | ✅ each |
| `CoreData()` | request / response types of `client/kv` (with its `service` request types), `client/batch`, `client/transaction`, `client/query` | ✅ `sdk/go/services/{kv,batch,transaction,query}` (§3.4) |
| `ClusterMgmt()` | `Cluster()`, `Health()`, `Operations()`, `Cache()` | ✅ each |
| `Security()` | `Auth()`, `Seal()`, `KMS()`, `Secrets()`, `Crypto()`, `Certificate()`, `DEK()`, `DynamicSecrets()`, `RBAC()` | ✅ each |
| `Security()` | `CertificateExt()`, `ACME()`, `Trust()`, `Attestation()`, `SSH()` | ✅ each |
| `Security()` | `Barrier()`, `Ceremony()`, `Credentials()`, `SealStore()` | ✅ each; an upstream failure is `ErrServiceUnavailable` |
| `Security()` | `SecretResolver()` | ✅; nil on a client built without a secret registry |
| `Identity()` | `IAM()` | ✅ |
| `Search()` | `Vector()`, `TimeSeries()` | ✅ each |
| `Storage()` | `Backup()`, `ObjectStorage()`, `ObjectStorageAdmin()`, `ObjectTransfer()`, `ParameterStore()` | ✅ each |
| `Async()` | `Scheduler()`, `Messaging()` | ✅ each |
| `ClusterMgmt()`, `Search()`, `Storage()`, `Async()` | request / response types of `client/cache`, `client/vector`, `client/timeseries`, `client/objectstorage`, `client/scheduler`, `client/messaging` | ✅ `sdk/go/services/{cache,vector,timeseries,objectstorage,scheduler,messaging}` (§3.4) |
| `AI()` | `Embedding()`, `Ollama()` | ✅ each |
| `AI()` | `RAG()` | ✅ |
| `BarrierCeremonyMgmt()` | `Ceremony()`, `CustodianGroup()`, `Share()` | ✅ each; `Ceremony()` is the `Security()` accessor, since go-quicbaas routes both to the same QRDB ceremony client; an upstream failure is `ErrServiceUnavailable` |
| `TenantMgmtService()` | `Tenant()` | ✅; an upstream failure is `ErrServiceUnavailable` |
| agentic | `Orchestrator()`, `Project()`, `Account()`, `SDLC()` | ✅ each |
| agentic | container-trust types from `go-quicbaas/sdk/go/orchestration` | ✅ `sdk/go/services/orchestration` (§3.1) |
| agentic | request / response types of `client/orchestrator`, `client/project`, `client/account`, `client/sdlc` | ✅ `sdk/go/services/{orchestrator,project,account,sdlc}` (§3.2) |
| agentic | a platform container attestor registered into `WithContainerAttestor`: this host, device registry lookup, golden PCRs from the device profile, quarantine and re-attestation on drift | ✅ `container.FleetContainerAttestor` in the embedded server (§3.3) |
| agentic | container attestation of a remote device, a recorded verdict on a pass, TOFU capture of a missing baseline | `MISSING — docs/13 G7` |
| service registry | `Discovery()`, `DataStore()` | ✅ each; an upstream failure is `ErrServiceUnavailable` |
| connection | `Transport()` | ✅ |
| qrdb surface go-quicbaas does not route | `SQL()`, `Collections()`, `Lock()`, `Lease()` and the rest | `MISSING — docs/13 G1` |

A re-exported accessor rides the side-client's transport (`QuicBaaSTransport`:
unix, grpc, rest, quic or mcp) to quicbaasd, so its transport coverage is
go-quicbaas's own. platformd itself serves only `Cache()`, `Scheduler()`,
`Messaging()` and `ObjectStorage()` of these groups (§3.5).

### 3.1 Container-trust types

`sdk/go/services/orchestration` re-exports the trust axis as aliases and
thin functions. Values are the upstream ones, so `errors.As` matches across the
boundary.

| Identifier | Kind |
|---|---|
| `TrustLevel`: `TrustLevelDefault`, `TrustLevelNone`, `TrustLevelPinned`, `TrustLevelAttested`, `TrustLevelMeasured` | type alias, constants |
| `TrustPolicy`: `TrustPolicyOptIn`, `TrustPolicyPinned`, `TrustPolicyAttested`, `TrustPolicyMeasured` | type alias, constants |
| `TrustCapabilities` (`DigestPinning`, `HostTPM`, `MeasuredLaunch`) | type alias |
| `ResolveTrustLevel(requested, serverPolicy, tenantOverride, caps) (TrustLevel, error)` | function |
| `ParseTrustLevel(string)`, `ParseTrustPolicy(string)` | function |
| `TrustLevelViolationError` (`Requested`, `Policy`, `Reason`) | error type alias, from `ResolveTrustLevel` |
| `InputValidationError` (`Field`, `Message`), `ErrInvalidInput` | error type alias and sentinel, from the `Parse*` functions |

`ResolveTrustLevel` is deny-by-default: a tenant override may only tighten the
server policy, and a level below the floor or one the host cannot prove is a
`*TrustLevelViolationError`, never a downgrade.

### 3.2 Agentic client types

Each agentic accessor has a sibling package that re-exports the request,
response and record types of its go-quicbaas client, so a caller never imports
go-quicbaas. Every identifier is a type alias or a constant bound to the
upstream value.

| Accessor | Package | Replaces | Constants |
|---|---|---|---|
| `Orchestrator()` | `sdk/go/services/orchestrator` | `go-quicbaas/sdk/go/client/orchestrator` | `SandboxMode*`, `SessionTurnRole*`, `SpendLevel*`, `SpendPolicy*`, `WorkflowMode*`, `TurnStatusAccepted`, `SpendUnattributed` |
| `Project()` | `sdk/go/services/project` | `go-quicbaas/sdk/go/client/project` | `ProjectRole*` |
| `Account()` | `sdk/go/services/account` | `go-quicbaas/sdk/go/client/account` | `CredentialHealth*`, `Provider*`, `Refresh*`, `Status*` |
| `SDLC()` | `sdk/go/services/sdlc` | `go-quicbaas/sdk/go/client/sdlc` | none |

Each package also aliases the upstream `Client` interface, so a caller can name
the accessor's return type. `orchestrator` re-exports the two prompt errors,
`EmptyTurnError` and `MissingTurnIDError`, and `errors.As` matches them across
the boundary. The packages leave out what only a transport implementer needs:
the `NewClient` constructors, the orchestrator `*Wire` envelopes and the
`NewPromptSession*` response builders, and `sdlc.SDLCCapableTransport`.

`sdk/go/services/auth` is a second, purpose-built adapter over
`Security().Auth()` for `platformctl auth`: `Login`, `AddFactor`,
`ListFactors`, `RemoveFactor`, `RotateFactor`, `RelabelFactor`. `platformctl barrier` uses
`QuicBaaS().Security().Barrier()` directly; `Client.Barrier()` remains for
callers of the platform `BarrierService`.

### 3.3 Platform container attestor

The embedded QuicBaaS server registers
`pkg/storage/quicbaas.ContainerAttestorAdapter` through `WithContainerAttestor`
when it starts. `platformd` then installs `container.FleetContainerAttestor` into
it, so `Security().Attestation().AttestContainer` on the embedded transport is
answered by the platform. The attestor is not installed on a node without:

- `attestation.reporting.enabled`, which provides the control plane's own
  device record;
- the device, profile and attestation services;
- a host TPM;
- a container runtime binary.

On such a node the call returns `ErrContainerAttestorNotAvailable`.

Only this host can be attested; a request naming another device is refused.
The fail-closed rules are in
[`docs/compute/engineering.md`](../compute/engineering.md) §5, under "The fleet
container attestor fails closed".

### 3.4 Application and search client types

The application, search and data-service accessors follow §3.2: each has a
sibling package that re-exports the request, response and value types of its
go-quicbaas client, plus its `Client` interface. Every identifier is a type alias or a
constant bound to the upstream value.

| Accessor | Package | Replaces | Constants |
|---|---|---|---|
| `KV()` | `sdk/go/services/kv` | `go-quicbaas/sdk/go/client/kv`, `go-quicbaas/sdk/go/service` | `ConsistencyLevel*`, `WriteMode*`, `Event*` |
| `Batch()` | `sdk/go/services/batch` | `go-quicbaas/sdk/go/client/batch` | `Op*` |
| `Transaction()` | `sdk/go/services/transaction` | `go-quicbaas/sdk/go/client/transaction` | `Compare*`, `TxnOp*` |
| `Query()` | `sdk/go/services/query` | `go-quicbaas/sdk/go/client/query` | `Op*` |
| `Cache()` | `sdk/go/services/cache` | `go-quicbaas/sdk/go/client/cache` | none |
| `Vector()` | `sdk/go/services/vector` | `go-quicbaas/sdk/go/client/vector` | `FilterOperator*`, `IndexType*` |
| `TimeSeries()` | `sdk/go/services/timeseries` | `go-quicbaas/sdk/go/client/timeseries` | `Aggregate*` |
| `ObjectStorage()` | `sdk/go/services/objectstorage` | `go-quicbaas/sdk/go/client/objectstorage` | `ReplicationMode*` |
| `Scheduler()` | `sdk/go/services/scheduler` | `go-quicbaas/sdk/go/client/scheduler` | `JobStatus*`, `JobType*`, `OwnerType*` |
| `Messaging()` | `sdk/go/services/messaging` | `go-quicbaas/sdk/go/client/messaging` | `Codec*`, `MessageType*`, `EventType*`, `Op*` |
| `Backup()` | `sdk/go/services/backup` | `go-quicbaas/sdk/go/client/backup` | none |
| `ParameterStore()` | `sdk/go/services/parameterstore` | `go-quicbaas/sdk/go/client/parameterstore` | none |
| `Operations()` | `sdk/go/services/operations` | `go-quicbaas/sdk/go/client/operations` | none |
| `ObjectStorageAdmin()` | `sdk/go/services/objectstorageadmin` | `go-quicbaas/sdk/go/client/objectstorageadmin` | `BackendType*`, `StorageTier*`, `GCStatus*` |
| `ObjectTransfer()` | `sdk/go/services/objecttransfer` | `go-quicbaas/sdk/go/client/objecttransfer` | `Compression*` |
| `Embedding()` | `sdk/go/services/embedding` | `go-quicbaas/sdk/go/client/embedding` | `Provider*`, `InputType*`, `Status*` |
| `Ollama()` | `sdk/go/services/ollama` | `go-quicbaas/sdk/go/client/ollama` | none |
| `RAG()` | `sdk/go/services/rag` | `go-quicbaas/sdk/go/client/rag` | none |

The upstream packages of the four CoreData rows and of the eight rows from
`Backup()` to `RAG()` export no sentinel error. The key-value request types (`PutRequest`,
`GetRequest`, `DeleteRequest`, `ListRequest` and their responses) live in
`kv`; `batch`'s `Put`, `Get` and `Delete` take slices of them.

`messaging` also forwards `NewDeltaBuilder()` and `NewDeltaApplier[E]()`,
because the upstream `DeltaBuilder` and `DeltaApplier[E]` keep their state
unexported and cannot be built any other way. `kv` forwards the watch options
(`WithStartRevision`, `WithPrevKV`, `WithProgressNotify`, `WithFilterPut`,
`WithFilterDelete`) for the same reason. The packages leave out the
`NewClient` constructors, which take a raw go-quicbaas transport.

An accessor returns nil when the SDK does not serve the service, and
`NewClientFromSDK(nil)` fails with `ErrNilSDKClient`.

platformd serves Cache, Scheduler, Messaging and ObjectStorage itself (§3.5).
Every other accessor in the table is reached only through the side-client
(§3), and `platformctl` has no command group for it.

### 3.4.1 ACME client types

`sdk/go/services/ca/acme.go` re-exports the ACME **client** types of the
go-quicbaas SDK root package (`go-quicbaas/sdk/go`, `services_security.go`),
so a program that wants a certificate by device attestation imports only the
SDK. Every type is an alias and every constant is bound to the upstream value.
They sit beside the platform CA service's own types in `types.go`, which are
not aliases.

| Kind | Names in `sdk/go/services/ca` | Upstream source |
|---|---|---|
| Types | `ACMEClient`, `ACMEClientConfig`, `ACMEClientParams`, `ACMECertificateRequest`, `ACMEEnrollmentConfig`, `ACMEOrder`, `ACMEOrderIdentifier`, `ACMEOrderStatus` | the same names in `go-quicbaas/sdk/go` |
| Constructor and error | `NewACMEClient` (a function that forwards to the upstream one), `ACMEErrInvalidConfiguration` | the same names in `go-quicbaas/sdk/go` |
| Challenge types | `ACMEChallengeTypeHTTP01`, `ACMEChallengeTypeDNS01`, `ACMEChallengeTypeDeviceAttest01` (`device-attest-01`), `ACMEChallengeTypeEnroll01`, `ACMEChallengeTypeEndorse01` | the same names in `go-quicbaas/sdk/go` |
| Statuses | `ACMEStatusValid`, `ACMEStatusPending`, `ACMEStatusProcessing`, `ACMEStatusReady`, `ACMEStatusInvalid`, `ACMEStatusDeactivated`, `ACMEStatusExpired`, `ACMEStatusRevoked` | the same names in `go-quicbaas/sdk/go` |

```go
import "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/ca"

enrol := ca.ACMEEnrollmentConfig{
    Challenge:    ca.ACMEChallengeTypeDeviceAttest01,
    CommonName:   "device-01",
    PCRSelection: []int{0, 7},
}
params := &ca.ACMEClientParams{
    AccountSigner: accountKey, // a crypto.Signer
    Config:        &ca.ACMEClientConfig{DirectoryURL: directoryURL},
    Storage:       accountStorage,
}
client, err := ca.NewACMEClient(params)
```

`NewACMEClient` refuses nil params with `ACMEErrInvalidConfiguration`, and
params without an account signer or account storage with an error of its own.
The account storage is a go-qrdb DAO of an upstream ACME account entity that
the go-quicbaas SDK does not re-export, so this package does not name it yet.

These are the client's types only. The pinned upstream server does not serve
a complete `device-attest-01` flow, and no test here runs an enrolment end to
end. The platform's own ACME server, its challenge types and its
configuration are described in [../ca/acme.md](../ca/acme.md).

### 3.5 Application services on platformd

ObjectStorage (objects group: put, get, delete, head, list, copy, list by tag,
list by tenant) follows the same service-layer, REST, QUIC (`0x60`), MCP and
scope rules as the three below; its routes, sub-opcodes, tools and
pin-specific limits are in [../objectstorage/api-reference.md](../objectstorage/api-reference.md).
Unlike the three, the embedded transport serves it. A put or copy must name
`target_backend`, because the pinned SDK's object store has no primary
backend to choose.

platformd serves `platform.v1.CacheService`, `SchedulerService` and
`MessagingService` (`pkg/api/grpc/proto/{cache,scheduler,messaging}.proto`)
over the composed go-quicbaas SDK its quicbaas DAO factory holds. Each
transport calls one gRPC service instance, and that instance calls the service
layer in `pkg/appservices`. The service layer validates the request and is the
only code that calls the SDK client.

On REST (`pkg/api/rest/app_service_handlers.go`) each RPC is one route. An item
route names its job or channel in the path. A GET or DELETE route takes its
filters from the query string, named after the proto field: an enum by name or
number, and a map field such as `tags` as repeated `key=value` parameters. Any
other route takes the rest of the request as a protojson body. A body field
that disagrees with the path is `400`. A gRPC status becomes its HTTP twin:
`UNAVAILABLE` `503`, `INVALID_ARGUMENT` `400`, `NOT_FOUND` `404`, and anything
unmapped `500`. Errors use the `{error, code, timestamp}` envelope.

Both REST listeners serve this route table, and both call the server instances
the other transports call. The daemon REST listener checks each route's scope
with `restapi.ScopeGuard` ([docs/daemon/api.md](../daemon/api.md)). The
platformd HTTPS listener in webservice mode mounts the same table through
`appServiceRoutes` (`pkg/webservice/v1/router.go`). There each route sits
behind the admin role gate and then checks its own scope. The check needs an
auth middleware that authorizes scopes (`middleware.ScopeAuthorizer`, which the
IAM `PlatformTokenMiddleware` implements); with any other, every one of these
routes answers `403`. A daemon without any of these services mounts none of the
routes; with only some of them, a route of a missing one answers `503`.

| Route | RPC |
|---|---|
| `GET /api/v1/cache/stats?entity_type=` | `CacheService/GetStats` |
| `GET`, `PATCH /api/v1/cache/config` | `GetConfig`, `UpdateConfig` |
| `DELETE /api/v1/cache/entries?entity_type=&all=` | `Clear` |
| `POST /api/v1/scheduler/jobs` | `SchedulerService/CreateJob` (`201`) |
| `GET /api/v1/scheduler/jobs?owner_type=&owner_id=&status=&job_type=&tags=&limit=&offset=` | `ListJobs` |
| `GET`, `PATCH`, `DELETE /api/v1/scheduler/jobs/{job_id}` | `GetJob`, `UpdateJob`, `DeleteJob` |
| `POST /api/v1/scheduler/jobs/{job_id}/{trigger,pause,resume,cancel}` | `TriggerJob`, `PauseJob`, `ResumeJob`, `CancelJob` |
| `GET /api/v1/scheduler/jobs/{job_id}/history?limit=&offset=&start_time_unix_ms=&end_time_unix_ms=&status=` | `GetJobHistory` |
| `GET /api/v1/scheduler/status` | `GetStatus` |
| `POST`, `GET /api/v1/messaging/channels` | `MessagingService/CreateChannel` (`201`), `ListChannels` |
| `GET`, `DELETE /api/v1/messaging/channels/{name}` | `GetChannel`, `DeleteChannel` |
| `POST /api/v1/messaging/channels/{channel}/messages` | `Publish` |
| `GET /api/v1/messaging/channels/{channel}/stats` | `GetChannelStats` |
| `GET /api/v1/messaging/stats`, `/dedup-stats` | `GetStats`, `GetDedupStats` |

On QUIC each service is a category opcode, `0x53` cache, `0x54` scheduler and
`0x55` messaging ([../daemon/api.md](../daemon/api.md) §4). `payload[0]` is the
`CacheSub*`, `SchedulerSub*` or `MessagingSub*` sub-opcode from
`sdk/go/wire/quicwire/appservice_opcodes.go`, and `payload[1:]` is the
MessagePack-encoded `platform.v1` request. Every request carries a body, even
an empty message. The status mapping follows the gRPC errors below:
`UNAVAILABLE` becomes `StatusUnavailable` naming the service,
`INVALID_ARGUMENT` becomes `StatusInvalidArgument`, an undecodable body is
`StatusInvalidRequest` and an unknown sub-opcode is `StatusPermissionDenied`
from the authorization guard.

On MCP (`pkg/api/mcp/app_service_tools.go`) each RPC is one tool. Arguments and
results use the proto3 JSON mapping with proto field names: an enum travels by
name, a 64-bit integer as a string and bytes as base64. Each tool's input
schema lists its request's fields. An argument the request does not have is
refused as invalid. A gRPC status becomes the JSON-RPC error code of its class
(`sdk/go/wire/mcpwire`), and the SDK maps it back. A daemon whose MCP provider
has no server for the service answers `UNAVAILABLE`.

| Tool | RPC |
|---|---|
| `cache_stats`, `cache_config_get`, `cache_config_update`, `cache_clear` | `CacheService/GetStats`, `GetConfig`, `UpdateConfig`, `Clear` |
| `scheduler_job_create`, `scheduler_job_list`, `scheduler_job_get`, `scheduler_job_update`, `scheduler_job_delete` | `SchedulerService/CreateJob`, `ListJobs`, `GetJob`, `UpdateJob`, `DeleteJob` |
| `scheduler_job_trigger`, `scheduler_job_pause`, `scheduler_job_resume`, `scheduler_job_cancel` | `TriggerJob`, `PauseJob`, `ResumeJob`, `CancelJob` |
| `scheduler_job_history`, `scheduler_status` | `GetJobHistory`, `GetStatus` |
| `messaging_channel_create`, `messaging_channel_list`, `messaging_channel_get`, `messaging_channel_delete` | `MessagingService/CreateChannel`, `ListChannels`, `GetChannel`, `DeleteChannel` |
| `messaging_publish`, `messaging_channel_stats`, `messaging_stats`, `messaging_dedup_stats` | `Publish`, `GetChannelStats`, `GetStats`, `GetDedupStats` |

Every route, opcode and tool requires the scope of its RPC:

| RPC | Scope |
|---|---|
| `CacheService/GetStats`, `GetConfig` | `cache:read` |
| `CacheService/UpdateConfig` | `cache:write` |
| `CacheService/Clear` | `cache:delete` |
| `SchedulerService/GetJob`, `ListJobs`, `GetJobHistory`, `GetStatus` | `scheduler:read` |
| `SchedulerService/CreateJob`, `UpdateJob`, `TriggerJob`, `PauseJob`, `ResumeJob`, `CancelJob` | `scheduler:write` |
| `SchedulerService/DeleteJob` | `scheduler:delete` |
| `MessagingService/GetChannel`, `ListChannels`, `GetStats`, `GetDedupStats`, `GetChannelStats` | `messaging:read` |
| `MessagingService/CreateChannel`, `Publish` | `messaging:write` |
| `MessagingService/DeleteChannel` | `messaging:delete` |

Wire rules:

- Times are Unix milliseconds and durations are milliseconds; `0` means unset.
- Scheduler job and execution IDs are decimal strings, because a JSON number
  cannot carry a 64-bit ID exactly. A missing or non-decimal `job_id` is
  `InvalidArgument`.
- An `UNSPECIFIED` scheduler enum is no filter in `ListJobs` and
  `GetJobHistory`. In `CreateJob` it is refused for `job_type` and means
  `SYSTEM` for `owner_type`.
- `CacheService/UpdateConfig` changes only the fields that are set; a request
  with none set is `InvalidArgument`. `Clear` takes exactly one of
  `entity_type` and `all`.

Errors:

| Cause | Status |
|---|---|
| The node's DAO factory has no SDK, or the SDK does not serve the service (the embedded transport answers `UnknownMethodError`) | `UNAVAILABLE`, `ErrorInfo` reason `SERVICE_NOT_CONFIGURED`, metadata `service` = `cache`, `scheduler`, `messaging` or `objectstorage` |
| The request fails validation | `INVALID_ARGUMENT`, naming the field |
| The SDK answers with a typed error (`QBError`) | its code's gRPC twin, as `barrier.SDKCode` maps it: `NotFound` `NOT_FOUND`, `AlreadyExists` and `Conflict` `ALREADY_EXISTS`, `InvalidInput` `INVALID_ARGUMENT`, `Unavailable` `UNAVAILABLE`, and so on |
| The SDK answers with a gRPC status | that status code |
| Any other SDK failure | `INTERNAL` |

The embedded transport of the pinned go-quicbaas `sdk/go v0.12.0-alpha` serves
none of the three. It has no `quicbaas.Scheduler` or `quicbaas.Messaging`
handlers, and its `quicbaas.Cache` handlers are keyed `GetStats`, `Clear`,
`GetConfig` and `UpdateConfig`, while the SDK's cache client sends
`GetCacheStats`, `ClearCache`, `GetCacheConfig` and `UpdateCacheConfig`. On a
node that runs the embedded SDK, every call therefore answers
`SERVICE_NOT_CONFIGURED`.

Messaging leaves out `Subscribe`, `Unsubscribe`, `WatchChannel` and
`PublishDelta`. A subscription delivers to the SDK session that opened it, and
a delta is computed from values held in the caller's process, so none of the
four has a meaning when platformd makes the call for a remote caller. A caller
that needs them uses the side-client.
