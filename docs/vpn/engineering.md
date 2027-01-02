# Remote-Access VPN — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/sdn/gateway/services/vpn`, `pkg/sdn/gateway/ipc`, `pkg/sdn/tunnel`, `pkg/vpn` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The operator control plane, the admission core and listener, both data planes
> and the client agent are implemented. `gatewayd` does not assemble the VPN
> runtime: it refuses a configured `management_vpn` service with
> `ErrRuntimeMissing`, so no deployed gateway opens the listener. The gateway
> has no implementation of the person-factor check (`FactorVerifier`), and the
> client has no PIV signer (§1).
> Feature folder: [architecture.md](architecture.md) · engineering (this file) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## 1. Exported surface

### Consumed as-is

| Identifier | Package | Role here |
|---|---|---|
| `Peer`, `PeerFromTLS`, `Decision`, `Reason`, `Auditor` | `pkg/attestation/calleradmission` | Device identity and the audit sink; `Policy` satisfies `IdentityPolicy` |
| `NewService`, `WithTPM`, `HostQuoter`, `CollectHostAttestation` | `pkg/attestation/service` | The client's quote over the session nonce |
| `DeviceVerdict` | `pkg/attestation/verdict` | What a `Verifier` answers; the lease depends on it |
| `HostAttestation`, `PCRValue` | `pkg/attestation/manifest` | What the agent submits |
| `OPAEngine`, `NewOPAEngine()`, `EvaluationResult` | `pkg/policy/opa` | Posture evaluation |
| `ReadSecureBootStatusFromDir` | `pkg/uefi` | Posture fact: Secure Boot |
| `NewReader`, `WithSecurityFSPath` | `pkg/ima` | Posture fact: IMA |
| `Allocator` (`GetPoolByName`, `Allocate`, `AllocateSpecific`, `Renew`, `Release`, `GetAllocation`, `GetAllocationsByPool`) | `pkg/sdn/ipam` | The lease's address |
| `xkms.NewTPM2`, the `xkms/fido2` handler | quicbaas SDK (`sdk/go`) | The client's TPM and FIDO2 authenticator |
| `quic-go`, its `http3` package and `connect-ip-go` | `github.com/quic-go` | MASQUE transport |

### Core (`pkg/sdn/gateway/services/vpn`)

| Identifier | Contract |
|---|---|
| `Service`, `New(deps Deps, cfg Config) (*Service, error)`, `Start/Stop/Active/Health`, `Config()` | Same lifecycle shape as `services/firewall`; `New` refuses an invalid config or a missing dependency before anything runs |
| `Deps{Identity IdentityPolicy, Verifier, Posture PostureEvaluator, Factors FactorVerifier, IPAM ipam.Allocator, DataPlanes map[DataPlaneKind]DataPlane, Leases LeaseStore, Audit calleradmission.Auditor, Clock, Logger}` | Every dependency is an interface; `calleradmission.Policy` and `opa.OPAEngine` satisfy theirs directly. Nothing outside the tests implements `Verifier` or `FactorVerifier` |
| `(*Service).Challenge() ([]byte, error)`, `Admit(ctx, *AdmissionRequest) (*Lease, error)`, `Renew(ctx, LeaseID, *Evidence) (*Lease, error)`, `Revoke(ctx, LeaseID, RevokeReason) error`, `Leases(ctx)`, `Lease(ctx, id)`, `Sweep(ctx)`, `ZonesAllowed([]string) bool` | The five-step pipeline; nonces are single-use with `NonceTTL`; `Sweep` runs from the clock's ticker every 30 s and is callable directly |
| `AdmissionRequest{Peer, DeviceID, TenantID, Nonce, Attestation *manifest.HostAttestation, Posture, PersonFactor, DataPlane, Keys PeerKeys, RequestedZones}`, `Evidence{Nonce, Attestation, Posture, PersonFactor}` | Wire form in [api.md](api.md) |
| `PeerKeys{WireGuardPublicKey, ClientCertificateSHA256}` | The client-side material a lease carries: the peer key the WireGuard plane programs, and the fingerprint of the admitted mTLS client certificate the MASQUE plane binds a session by. Admission fills the fingerprint in; a request cannot assert it |
| `Lease{ID, DeviceID, TenantID, Address netip.Prefix, Zones, DataPlane, Keys, IssuedAt, ExpiresAt, Renewals, Verdict VerdictSummary, ClientExpiresAt}`, `LeaseID`, `RevokeReason` (`expired`, `operator`, `client`, `replaced`, `attestation-failed`, `posture-violation`) | Tenant-scoped; `MemoryLeaseStore` holds the gateway's leases (on its own, or as the local half of the control-plane projection, §1 Gateway service) and is the test store |
| `(*Service).Restore(ctx) error`, `ErrLeaseNotRestored{LeaseID, Reason, Cause}` | Reinstates the leases the store holds after a restart: each takes its address back (an allocation its device still holds is kept) and has its peer installed. A lease that expired, or whose data plane, zones or address this gateway can no longer give it, is dropped from the store, its address released only if its device holds it, and reported; the reports are joined. Not started is `ErrNotStarted`; an unreadable store `ErrLeaseStoreUnavailable`. Called after `Start` and before the enrolment set, whose sweep then revokes the restored leases of withdrawn peers |
| `PostureReport{SecureBoot, IMA, FDE, AgentVersion, OSRelease, KernelRelease, CollectedAt}`, `VerdictSummary{Passed, Cryptographic, ProfileID}` | The OPA input is `{"posture": report, "verdict": summary}` |
| `DataPlane` interface — `Kind()`, `InstallPeer(ctx, *Lease) error`, `RemovePeer(ctx, LeaseID) error`; `ManagedDataPlane` adds `Start(ctx)`/`Stop(ctx)` | Both shipped planes are managed: the gateway starts them before the service admits leases and stops them after |
| `PeerReconciler` (`ReconcilePeers(ctx, keep)`), `PeerDeadlineExtender` (`ExtendPeer(ctx, *Lease)`) | Optional sides of a `DataPlane`: remove every peer whose lease is not kept, and move the deadline of a peer the plane already holds |
| `LeaseStore`; `PendingDeleteStore` adds `RetryPendingDeletes(ctx)`, `RecordedLeaseStore` adds `GetRecorded(ctx, id)` | The lease store, and the optional sides the control-plane projection implements |
| `Config{Listener{BindHost, Port}, DataPlanes, Pool, LeaseTTL, RenewWindow, RequirePersonFactor{OnAdmit, OnRenew}, PosturePolicy, AllowTo, NonceTTL, WireGuard{ListenPort, KeyRef, Address}, MASQUE{Template, Routes}}`, `WithDefaults`, `Validate`, `Offers` | §5; `Validate` is the startup refusal |
| `DataPlaneMASQUE` (every build), `DataPlaneWireGuard` (`//go:build !fips` file) | Under `fips` the WireGuard symbol does not exist and `Validate` refuses `data-planes: [wireguard]` as a kind this build does not offer |
| `Enrolment{TenantID, DeviceID, Zones}`, `(*Service).SetEnrolments(ctx, []Enrolment) error`, `Enrolments()` | A peer is an operator enrolment delivered by the control plane. Admission checks it right after identity: no enrolment → `ErrPeerNotEnrolled`; a requested zone outside a non-empty `Zones` → `ErrZoneNotAllowed`. Before the first delivery nothing is enrolled. A new set revokes (`operator`) every lease it no longer covers. Admission checks the enrolment again after the person factor and keeps it from that check to the lease write under `enrolGate`, which `SetEnrolments` holds exclusively while it publishes and sweeps: a peer withdrawn while its attestation runs is refused (`ErrPeerNotEnrolled`) and holds no lease, and a lease committed just before a withdrawal is in the sweep. Peers are keyed by the (tenant, device) pair, never a joined string, so `("a/b", "c")` and `("a", "b/c")` are two peers. A structurally malformed set (empty tenant or device, a duplicate) is refused whole (`ErrInvalidEnrolment`) and the previous one stays. A peer asking for a zone outside `allow-to` is refused alone, fail closed: it is not enrolled, its leases are revoked, the rest of the set applies, and `RejectedEnrolments()` reports it with the `ErrZoneNotAllowed` text until a later set no longer carries it. Renewal re-checks the enrolment |
| `PosturePolicy{TenantID, Name, Module}`, `CompilePosturePolicy(ctx, PosturePolicy) (*opa.OPAEngine, error)`, `(*Service).SetPosturePolicies(ctx, []PosturePolicy) error`, `PosturePackage` | A tenant policy compiles in an engine of its own, replacing the embedded default, so it must declare `package vpn.posture` and cannot merge with another tenant's rules. The service judges a tenant by its policy named after `posture-policy`, else by the gateway default. A delivered policy that does not compile refuses its tenant (`ErrPostureUnavailable`), never falls back |
| `pkg/policy/opa/policies/vpn_posture.rego` (package `vpn.posture`) | Embedded; rules `verdict-required`, `verdict-passed`, `verdict-cryptographic`, `posture-required`, `secure-boot-enabled`, `secure-boot-setup-mode`, `fde-root-encrypted`, `ima-enabled`, `ima-policy-loaded`, `agent-version` |

### Admission listener (`pkg/sdn/gateway/services/vpn`)

| Identifier | Contract |
|---|---|
| `NewAdmissionListener(svc *Service, ListenerDeps{Certificate tls.Certificate, ClientCAs ClientCASource, Logger}) (*AdmissionListener, error)` | Binds to `Config.Listener`. A missing service, certificate or CA source is `ErrDepsMissing` |
| `ClientCASource` — `CAPool(ctx) (*x509.CertPool, error)` | The device-identity anchor; `*trust.Anchor` satisfies it. It is read on every handshake, so a rotated anchor applies to the next connection. An error or a nil pool fails the handshake (`ErrListenerTrust`) and never falls back to the system roots |
| `(*AdmissionListener).Start(ctx)`, `Done()`, `Addr()` | `Start` binds (`ErrListenerBind`) and serves TLS 1.3 with `RequireAndVerifyClientCert` until `ctx` is cancelled. It then shuts down, gives in-flight calls a 10 s grace, releases the port and closes `Done`. A listener starts once (`ErrAlreadyStarted`) |
| The routes and bodies of `wire.go` (Control plane, below); `(*AdmissionRequestWire).request`, `(*RenewalRequestWire).evidence` | [api.md](api.md) §5. A handler decodes a wire body, converts it (a PCR value that is not hex is `ErrInvalidRequest`), calls the `Service` and encodes the lease with `LeaseToWire` and `Config.RenewWindow`; every admission decision is the service's. The challenge offers `Config.DataPlanes` in order. The lease's `endpoint` is empty: no plane gives the listener one |
| `(*Service).OwnLease(ctx, LeaseID, *calleradmission.Peer) (*Lease, error)` | Renew and disconnect act only on the lease whose `ClientCertificateSHA256` matches the presented certificate (constant-time compare); anything else is `ErrLeaseNotFound` |
| `RefusalOf(err)` → `RefusalWire{Reason, Rules}` | Every refusal goes through `RefusalOf` (§3); an unmatched error is `internal` (500) and only the class reaches the client. The client's exit code is `pkg/vpn/agent`'s `ExitCode` |

### Data planes

| Identifier | Package | Contract |
|---|---|---|
| `NewWireGuardPlane(hub WireGuardHub, logger) (ManagedDataPlane, error)` (`//go:build !fips`) | `pkg/sdn/gateway/services/vpn` | One kernel peer per lease, whose only allowed address is the lease address. `Start` brings the hub up, `Stop` removes it with every peer |
| `WireGuardHub` interface — `Up`, `Down`, `SetPeer(ctx, publicKey, allowed)`, `RemovePeer(ctx, publicKey)`, `PublicKey()`, `ListenPort()` | same | `*tunnel.WireGuardHub` satisfies it; the plane never sees the server private key |
| `NewMASQUEPlane(cfg MASQUEConfig, dev PacketDevice, logger) (ManagedDataPlane, error)` | same | CONNECT-IP over HTTP/3; a lease binds an address to the client certificate it was admitted under, and the session presenting that certificate is assigned that address |
| `MASQUEConfig{BindHost, Port, Template, TLS, Routes}`, `PacketDevice` | same | `Validate` refuses a listener without a server certificate, without verified client certificates, or with no advertised route. `Stop` is terminal — it closes the host device, which cannot be reopened, so a restart builds a new plane |
| `tunnel.WireGuardHub`, `NewWireGuardHub(logger, WireGuardHubConfig{Name, KeyRef, ListenPort, Addresses, MTU}, KeyProvider)` (`!fips`) | `pkg/sdn/tunnel` | The hub device: many roaming peers on one interface, keyed once from the `KeyProvider` and zeroized |
| `tunnel.TUN`, `OpenTUN(TUNConfig{Name, Addresses, MTU, Routes})` | `pkg/sdn/tunnel` | The MASQUE planes' host-side layer-3 device. `Routes` are installed as link routes through it; a route that fails removes the device |
| `tunnel.WireGuardClient`, `NewWireGuardClient`, `Up(WireGuardClientConfig)`, `Down(name)`, `GenerateWireGuardKey` (`!fips`) | `pkg/sdn/tunnel` | The client WireGuard link: one peer (the gateway), its address, and a route per lease route through it |

### Datapath process

| Identifier | Package | Contract |
|---|---|---|
| `VPNPlaneService.InstallVPNPeer`, `RemoveVPNPeer`, `ReconcileVPNPeers`, `RenewVPNPeer`; `VPNPeer{lease_id, data_plane, address, wireguard_public_key, client_certificate_sha256}`, `ReconcileVPNPeersRequest{data_plane, lease_ids}`, `VPNPeerRefusal{class, field, reason, existing_lease_id}`, `VPNPeerRefusalClass` | `pkg/sdn/gateway/ipc` (`proto/ipc.proto`) | The `DataPlane` seam across the `wireguard` process's socket, all four verbs under one policy: on the socket whose `Policy.VPNPlane` is set, the supervisor's uid and the service account (`DatapathUIDs`) may call them; every other process's socket, the datapath's included, refuses them to every uid. `RenewVPNPeer` extends the deadline of a peer the plane already holds and never installs one. `ReconcileVPNPeers` is the bulk form of `RemoveVPNPeer`: every peer of the named plane whose lease is not in `lease_ids` is removed, and nothing else is touched; the vpn child sends it at `Restore` with its stored leases and again from `Sweep` while a failed reconciliation is owed. An empty `data_plane`, or an empty or repeated lease id, is `INVALID_REQUEST`. A plane's refusal travels in the response with the class of its typed error (`INVALID_REQUEST`, `PEER_KEY_INVALID`, `PEER_CONFLICT`, `NOT_STARTED`, `LEASE_NOT_FOUND`, `UNAVAILABLE`); an RPC error means the child never answered. A process hosting no planes refuses `UNAVAILABLE` |
| `(*ipc.Server).SetVPNPlanes(VPNPlanes)`, `SetVPNPlanesFailed(error)`, `ipc.VPNPlanes`; `(*ipc.Client).InstallVPNPeer`, `RemoveVPNPeer`, `ReconcileVPNPeers`, `RenewVPNPeer` | `pkg/sdn/gateway/ipc` | The `wireguard` process publishes its planes on its server (nil withdraws them; `SetVPNPlanesFailed` makes a full withdrawal refuse `UNAVAILABLE` while its planes failed to start); the vpn child's client reaches them on the `wireguard` process's socket, not on the datapath's `ApplyDesired` channel |
| `PlaneHost`, `NewPlaneHost(...ManagedDataPlane) (*PlaneHost, error)`, `Start`, `Stop`, `InstallVPNPeer`, `RemoveVPNPeer`, `ReconcileVPNPeers`, `RenewVPNPeer`, `ExpirePeers` | `pkg/sdn/gateway/services/vpn` | The child's side: it owns the planes (and `CAP_NET_ADMIN`), one per kind this build offers. `ReconcileVPNPeers` reaches a plane through `PeerReconciler.ReconcilePeers(keep)`; a hosted plane that does not implement it is `ErrDataPlaneUnavailable`. `NewPlaneHost` refuses no planes, a nil plane (`ErrDepsMissing`), a kind the build lacks or a kind twice (`ErrInvalidConfig`), so a FIPS child cannot host WireGuard. `Start` starts them in order and stops the started ones when one fails, and then removes every held peer whose lease deadline has passed (`ExpirePeers`), with no help from the admission service; `Stop` stops them in reverse. A request it cannot parse is `ErrInvalidRequest` (`peer`, `lease_id`, `address`, `data_plane`, `lease_ids`); a plane it does not host is `ErrDataPlaneUnavailable`; any untyped plane error is `UNAVAILABLE` with its text |
| `DatapathPlane`, `NewDatapathPlane(kind, DatapathPeers) (*DatapathPlane, error)`, `DatapathPeers` | `pkg/sdn/gateway/services/vpn` | The `DataPlane` of a process that does not own the plane; `*ipc.Client` is its `DatapathPeers`. A kind this build does not offer is `ErrDataPlaneUnavailable` (WireGuard under `fips`); no peers is `ErrDepsMissing`. It fails closed: an RPC that gets no answer (child down, socket gone, caller not admitted) is `ErrDataPlaneUnavailable` wrapping the RPC error, and a refusal is rebuilt as the same typed error, an unknown class as `ErrDataPlaneUnavailable` |

The `wireguard` process builds the hub plane in `vpnDataPlanes`
(`pkg/sdn/gateway/commands`), only in a `!fips` build whose configuration
offers `wireguard` and sets `wireguard.key-ref` and `wireguard.address` (§5).
`resolveVPNHubKey` resolves the key first; without a key, or without either
setting, the process hosts no plane and every peer RPC is refused. In a `fips`
build `vpnDataPlanes` logs a warning and returns no plane, so a FIPS `gatewayd`
starts no VPN data plane.
`serveProcess` wraps the planes in `NewPlaneHost`, starts them before it
listens and publishes them with `SetVPNPlanes`.

The hub's zone enforcement is installed before the plane is built:

- `installVPNHubZoneEnforcement` compiles `zone.CompileMatrix` from the
  resolved SDN zones. It fails when there are no zones or the
  `management-vpn` zone (`vpnHubZone`) is not declared.
- `classifyVPNHubIngress` puts traffic entering on `vpn-hub0` in
  `management-vpn`. `vpnHubZoneEnforcement.Allow` admits it only to a zone of
  the lease that the matrix opens from `management-vpn`, for a service the
  matrix cell allows.
- `InstallPeer` refuses a lease naming a zone the matrix does not open
  (`ErrZoneNotAllowed`).
- `installVPNHubForwardFilter` programs the `inet tp_vpn_hub` table over
  netlink from `compileVPNHubForwardRules`: accepts per lease from its address
  to the subnets of its zones, the replies to them, and a closing drop of
  everything else entering on `vpn-hub0`. `InstallPeer` adds a lease's accepts
  before the peer exists; `RemovePeer` and `ReconcilePeers` withdraw them;
  `Stop` deletes the table after the plane stopped cleanly.
- A missing or failed install erases the key and refuses the plane with
  `ErrVPNHubZoneUnenforced`, and the process fails its start.

### Gateway service (`pkg/sdn/gateway`, `pkg/sdn/gateway/state`)

| Identifier | Contract |
|---|---|
| `ManagementVPNServiceConfig{Enabled, vpn.Config}` (`management_vpn`) | The core `Config` inlined beside `enabled` (§5); `Validate` applies `WithDefaults` and the core's `Validate` when enabled, so a bad section stops gatewayd at load |
| `VPNRuntime{Identity, Verifier, Posture, Factors, IPAM, DataPlanes map[DataPlaneKind]VPNDataPlaneFactory, Leases, Audit, Listener vpn.ListenerDeps}`, `GatewayRuntime.VPN` | What the assembly hands the service. `Listener` is the admission listener's server certificate and device-identity anchor; without them the service refuses to build (`ErrServiceStartFailed` wrapping `ErrDepsMissing`). Planes are factories: every start builds them afresh, because a stopped MASQUE plane has closed its device. A nil `VPN` refuses the service with `ErrRuntimeMissing`; a configured kind without a factory refuses it with `ErrServiceStartFailed` wrapping `ErrDepsMissing`. A nil `Leases` is a `MemoryLeaseStore`; with a lease control plane set it becomes the local half of the projection (below) |
| `serviceBuilders["management-vpn"]` → `buildManagementVPN` | Builds the planes, then `vpn.New`, then the admission listener; a refusal stops the planes already built. `Start` rebuilds the projected leases (below), starts the planes in order, then the service, rolling back on the first failure; with a projection it then calls `Restore` (a dropped lease is logged, not fatal), without one it reconciles the peers the planes still hold (`ReconcileHostedPeers`), before applying the enrolment set, and it opens the listener last (a port that will not bind stops the service and the planes). `Stop` cancels the listener's context and waits for its port, then stops the service, then the planes in reverse; without a projection it first revokes every lease (`operator`) so the addresses return to the pool, with one it keeps them, because a stop is not a revocation and the next start reinstates them. The listener therefore runs wherever the service runs |
| `VPNLeaseControl` (`FetchDesiredConfig`, `PutVPNLease`, `DeleteVPNLease`), `(*Gateway).SetVPNLeaseControl(control, journal)`, `RevocationJournal`, `NewRevocationJournal`, `ErrRevocationJournal{Path, Op, Cause}`, `projectedLeaseStore` | The control plane as the record of the gateway's leases; `controlplane.Reporter` implements it and `gatewayd serve` sets it whenever the reporter runs, with the revocation journal at `<--data-dir>/vpn/pending-revocations.json`. Under the process model the gatewayd supervisor creates `<--data-dir>/vpn` before every launch of the unprivileged `vpn` child, mode `0700` and owned by the child's uid and gid, so the child can write its journal there (`process.Definition.StateDir`, `ErrStateDir`); a relaunched child keeps the leases it admitted and the revocations it journaled (`TestSupervisedRelaunch_AKilledVPNChildKeepsItsLeasesAndPendingRevocations`). The `vpn` child sets its lease control in `serveProcess`. A control plane set without a journal refuses the service (`ErrServiceUnavailable`). On start the service pulls the desired config once — the same pull, no second channel — loads its `vpn.leases` into the local store and keeps its `vpn` section for the apply. An unreachable control plane refuses the start (`ErrLeaseStoreUnavailable`) before any plane starts, rather than running on an empty projection; a recorded lease that does not parse refuses it (`ErrDesiredConfigInvalid{Field: "vpn.leases[i].address"}`). `Put` goes to the control plane first. A renewal it refuses is `ErrLeaseStoreUnavailable` and leaves the projection unchanged. An admission (a lease the projection does not hold) is journaled before its PUT is sent and cleared once the control plane and the projection both hold it; a journal that cannot be written refuses the admission before anything is sent. A PUT that fails — including one the control plane committed while its answer was lost — or a projection that refuses the lease after the control plane took it fails the admission (`ErrLeaseStoreUnavailable`) and withdraws it: the entry becomes a pending revocation and its DELETE is sent at once, so no failed admission is left recorded for a restart to reinstate. `Delete` (revoke, sweep) journals the revocation as pending, drops the lease from the projection, then sends the control-plane DELETE; a refused DELETE is `ErrLeaseStoreUnavailable` and stays pending, one that lands clears the entry. If the journal cannot be written, the revocation is durable only through the DELETE: one that lands drops the lease; one that is refused too keeps the lease and is `ErrLeaseStoreUnavailable` wrapping `ErrRevocationNotRecorded{LeaseID, Cause}`, and the service then refuses the revocation whole — the peer and the address stay, so the running gateway and a restarted one, which rebuilds the lease from the control plane, agree — until a retry (the caller's) is recorded. An expired lease is the exception: it is dead whether or not its deletion was recorded, and a restart drops it before anything else, so the sweep (or `Restore`) removes its peer anyway, owing a failed removal to the next sweep; only its address stays held until a later sweep records the deletion. The service therefore revokes in the order record, peer, address, and `Restore` deletes a dropped lease before releasing its address. Every sweep retries the pending DELETEs alone (`RetryPendingDeletes`, the optional `vpn.PendingDeleteStore`), never the peer removal or address release, so an address handed to another device meanwhile is left intact. A start loads the journal and leaves every lease it names out of the rebuilt projection — a pending revocation, or an admission a previous process journaled and never cleared, whose DELETE becomes pending — so neither survives a process restart and the device must be admitted afresh; a journal that cannot be read or parsed refuses the start (`ErrLeaseStoreUnavailable` wrapping `ErrRevocationJournal`). The journal is the pending revocations and the admissions in flight as JSON, replaced whole through a synced temporary file and a rename; a journal write that fails is `ErrLeaseStoreUnavailable` wrapping `ErrRevocationJournal`. Reads are local |
| `DesiredConfig.VPN` → `DesiredVPN{Peers []DesiredVPNPeer{TenantID, DeviceID, Zones}, PosturePolicies []DesiredVPNPosturePolicy{TenantID, Name, Module}, Leases []DesiredVPNLease}`, `DesiredVPNVerdict`, `SectionVPN` | The control plane's enrolment set and tenant posture policies, and the leases this gateway recorded (read only on start, above; each needs an ID, tenant, device, data plane, a prefix address and an expiry after its issue time, and no (tenant, ID) repeats; not part of the content version). `Gateway.Apply` validates it (tenant and device required, no duplicate (tenant, device) peer or (tenant, name) policy, compared field by field), records it and hands it to the running service: policies first, then enrolments. A section that arrives before the service starts is applied as it starts. A gateway that does not run the VPN ignores the section. A supervised VPN applies it in the `vpn` child: the supervisor sends that child the whole document on every apply and at each launch, and the child applies only the sections of the services it hosts |
| `Snapshot.VPN` → `VPNState{Running, Admissions, Refusals, LastRefusal, EnrolledPeers, LeasesByDataPlane, Leases []VPNLeaseState, PosturePolicyErrors, RejectedPeers []VPNRejectedPeer, Revocations, PostureViolations, Reattest *DurationHistogram}`, `(*Service).PosturePolicyErrors()`, `(*Service).RejectedEnrolments()` | The telemetry section; absent while the service is not running here. A tenant whose delivered policy is refused is listed with the reason, and so is every peer refused from the last enrolment set (`rejected_peers` in the API) |

### Control plane (`pkg/vpn`, `pkg/api/daemon`)

| Identifier | Contract |
|---|---|
| `NewService(quicbaas.Storage, *logging.Logger)`, `(*Service).EnrolPeer`, `ListPeers`, `RevokePeer`, `GetPosturePolicy`, `SetPosturePolicy`, `DeletePosturePolicy`, `ListPosturePolicies` | Peers and posture policies are platform-store records (§6). `EnrolPeer` is an upsert that keeps the first enrolment time. `SetPosturePolicy` compiles the module before storing it (`ErrInvalidPosturePolicy`); policy names are letters, digits, `_`, `-`, `.` |
| `(*Service).SetGatewaySnapshotStore`, `Status(ctx, gatewayID)` | Status reads the gateways' telemetry snapshots (`Snapshot.VPN`). Without a store it is `ErrStatusUnavailable`; an unknown gateway is `ErrGatewayNotFound` |
| `Lease{LeaseID, GatewayID, TenantID, DeviceID, Address, Zones, DataPlane, WireGuardPublicKey, ClientCertificateSHA256, IssuedAt, ExpiresAt, ClientExpiresAt, Renewals, Verdict}`, `NewLeaseStore(quicbaas.Storage, *logging.Logger)`, `(*LeaseStore).Put`, `Get`, `Delete`, `List(ctx, tenantID)`, `ListByGateway`, `Sweep` | The control-plane lease store (§6). A lease is written and deleted only by the gateway that issued it (`ErrLeaseOwnedByOtherGateway`); a malformed lease is `ErrInvalidArgument`; an unknown one is the core's `ErrLeaseNotFound`; every read or write the store cannot complete is the core's `ErrLeaseStoreUnavailable`. `List` orders by issue time, as `MemoryLeaseStore` does. `Sweep` removes the leases expired by the core's rule (`ExpiresAt` reached), re-reading each one under the lock `Put` and `Delete` take, so a renewal saved after the sweep listed it survives — the platform store has no conditional delete |
| `(*Service).DesiredVPN(ctx, gatewayID)` | The `vpn` section the daemon overlays on a gateway's desired config ([docs/gateway/engineering.md](../gateway/engineering.md)): the enrolled peers and policies, and the leases that gateway recorded. It sweeps the expired leases first |
| `(*Service).RecordGatewayLease(ctx, gatewayID, *DesiredVPNLease)`, `ReleaseGatewayLease(ctx, gatewayID, tenantID, leaseID)`, `restgateway.VPNLeaseSink` | The gateway's write-through of each admission, renewal and revocation, over the gateway-facing lease routes ([api.md](api.md) §6). Releasing a lease the store no longer holds succeeds |
| `VPNGRPCService`, `vpnErrToGRPC` | The one service every transport calls. Errors map as [api.md](api.md) §3; a daemon without the service refuses every RPC `Unavailable` |
| `sdk/go/services/vpn.Client`, `NewClientFromGRPC` | The Go client the CLI and the integration suite use, over any transport |
| `PathChallenges`, `PathAdmissions`, `LeasePath`, `LeaseRenewPath`; `ChallengeWire`, `AdmissionRequestWire`, `RenewalRequestWire`, `AttestationWire`, `PersonFactorWire`, `PeerWire`, `LeaseWire`, `EndpointWire`; `RefusalClass`, `RefusalWire`, `RefusalOf(err)`; `DecodeRequest(r, into)` (`pkg/sdn/gateway/services/vpn/wire.go`) | The admission listener's wire contract ([api.md](api.md) §5), shared by the listener and the client so the two cannot drift. `RefusalOf` is the one place a typed admission error becomes a reason class and an HTTP status. `DecodeRequest` is the listener's body rule — an unknown field or trailing data is `ErrInvalidRequest{Field: "body"}` — and the client's tests decode every body they send with it |
| `pkg/vpn/agent`: `Agent` (`New(Deps)`, `Connect`, `Disconnect`, `Lease`, `Posture`, `Renew`, `KeepAlive`), the `Device` / `PostureSource` / `FactorSigner` / `DataPlane` / `Gateway` / `StateStore` seams | The client admission: dial with the device certificate, fetch the challenge, pick a plane, bind the quote and the factor to the nonce, admit under `ConnectOptions.TenantID` (required: an empty tenant is `ErrInvalidOptions{Field: "tenant"}` before anything is dialled), bring the plane up, record the lease. A plane that fails to come up, or a lease that cannot be recorded, is torn down and revoked (`ErrRollback` when the cleanup itself fails). The undo runs on its own context, bounded at 10 s from the moment the cleanup begins and detached from the connect's cancellation, so a connect cancelled or timed out after admission still releases the peer and its address. `Disconnect` revokes and tears down; a lease the gateway no longer holds counts as gone |
| `(*Agent).Renew(ctx)`, `(*Agent).KeepAlive(ctx)`, `Deps.After`, `State.Factor`, `ErrLeaseLapsed` | Renewal over a fresh challenge: a `RenewalRequestWire` with the same quote, posture and person-factor evidence as an admission (the factor `connect` presented, kept in `State.Factor`). It names no device, plane, zones or peer; the gateway keeps the held lease's. A refusal ends the lease (revoke, plane down, state removed; `ErrRollback` when that fails) unless it is `renewal-not-open`, `nonce-unknown` or a 503, which keep it. The gateway itself revokes the lease when the posture policy cannot be read (`posture-unavailable`), so the client's next renewal is refused `lease-not-found`. A renewal answered with another lease or plane is `ErrInvalidResponse` and keeps the held lease. `KeepAlive` waits on `Deps.After` (default `time.After`) until each `RenewAtUnix`, retries any other failure every 30 s capped at expiry, ends an expired lease with `ErrLeaseLapsed` (which unwraps to the last failure), and returns nil when its context ends |
| `HTTPGateway`, `NewHTTPGateway`, `DialHTTPGateway` | The admission client (`Challenge`, `Admit`, `Renew` to `LeaseRenewPath`, `Revoke`): TLS 1.3, the device certificate as the client certificate, the gateway verified against the given roots. A non-2xx answer decodes as `RefusedError{Status, Class, Rules}`; anything that is not the contract is `ErrInvalidResponse` |
| `TPMDevice`, `NewTPMDevice(TPMDeviceConfig)`; `HostDevice`, `OpenHostDevice(HostDeviceOptions)` | The TPM-backed `Device`. `OpenHostDevice` opens the TPM from the platform configuration's `tpm` section through the SDK's `xkms.NewTPM2` (no key, blob or certificate store), names unnamed IAK/IDevID keys `<hostname>-iak` / `<hostname>-idevid` as platformd does, and signs the mTLS handshake with the IDevID key (`platform.NewTPMSigner`). The certificate chain comes from `--idevid-cert`, else the TPM's NV index. `Quote` is `attestation/service.CollectHostAttestation` over the nonce, carrying the IDevID certificate. A missing configuration, TPM, IDevID key or certificate is `ErrNoDevice` / `ErrIDevIDCertificate` (exit 1) |
| `HostPosture`, `NewHostPosture` | The posture collector (§4) |
| `FIDO2Signer`, `NewFIDO2Signer(FIDO2SignerOptions{RPID, CredentialID})` (`factor_fido2.go`) | The `FactorSigner` for the fido2 person factor, over the SDK's FIDO2 handler (`quicbaas/sdk/go/xkms/fido2`, `AssertWithOptions`) on the first authenticator attached to the host. It asks for a WebAuthn assertion whose challenge is the session nonce, under `RPID`, for `CredentialID` (unpadded base64url; empty lets the authenticator pick a discoverable credential), with `userVerification: discouraged` — a touch, no PIN (the SDK's PIN-carrying `Assert` is not re-exported). The factor's `Assertion` is the PublicKeyCredential JSON (`id`, `rawId`, `type`, `response{authenticatorData, clientDataJSON, signature, userHandle}`), its `CredentialID` the credential that asserted. A missing RP ID or a credential ID that is not unpadded base64url is `ErrInvalidOptions`; another factor kind is `ErrFactorUnsupported`; no authenticator, no touch or a failed close is `ErrAuthenticator`; an answer without a credential id is `ErrInvalidAssertion` (all exit 1) |
| `FileStateStore` (`/run/platformctl/vpn.json`, 0600 in a 0700 directory, atomic rename) | The held lease and the local session; no secrets |
| `ExitCode(err)`: 0, 4 refused, 5 posture violation, 6 not connected, 1 otherwise | The exit codes of [cli.md](cli.md). A refusal met while rolling back never decides the code |
| `VPNService` (`sdk/javascript/src/services/vpn-service.ts`), `PlatformClient.vpn`, `useVPN` | The JS client over the REST routes: the same eight operations, with the protojson field names and string 64-bit integers ([api.md](api.md) §2) |
| `web/src/app/(dashboard)/networking/vpn/page.tsx` (Networking → VPN) | The operator page over `useVPN`: gateway status and sessions, enrolled peers with enrol (`enrolPeer`; the zone field is comma-separated, empty for every allowed zone) and revoke, posture policies listed, viewed, edited and deleted after a confirmation (`deletePosturePolicy`). A refused enrolment, revoke, save or delete keeps its dialog open. A node without the control plane shows the not-available state; a daemon without gateway telemetry still lists peers and policies |
| `New` without a `Device` or `DataPlanes`; `ErrNoDevice` | Posture, state store and dialer are required; the device and the planes are not, so a host without them still reads its lease. `Connect` and `Disconnect` then fail with `ErrNoDevice` before any gateway is dialled (exit 1) |
| `platformctl vpn connect`, `disconnect`, `lease`, `posture`, `renew` (`pkg/cli/commands/vpn/client.go`) | The client verbs over `pkg/vpn/agent` ([cli.md](cli.md)). `--ca-file` gives the gateway's roots. `connect`, `renew` and `disconnect` open the host's `TPMDevice` (`OpenHostDevice`; `--device-id`, `--idevid-cert`) and close it on return; a host without one exits 1 with `ErrNoDevice`, and `disconnect` still tears down and forgets the local lease. `connect --foreground` runs `KeepAlive` under a SIGINT/SIGTERM context and disconnects when it ends. `clientDataPlanes` gives the agent WireGuard (absent under `fips`) on every verb that brings a plane up or down, and MASQUE only where its TUN can be held or ended: `connect --foreground`, `renew` and `disconnect` (in a process that holds no tunnel its `Down` is a no-op; the gateway's revoke ends the session). `connect --data-plane masque` without `--foreground` is `ErrForegroundRequired` (exit 1) before the TPM is opened. `connect` and `renew` build a `FIDO2Signer` from `--fido2-rp-id` / `--fido2-credential-id` before the TPM is opened (a bad flag exits 1 there); without them the agent has no signer and refuses a person factor, so `renew` of a fido2 lease takes the same flags, since the state records only the factor kind. `lease` and `posture` get no plane. The verbs are tested against an `httptest` server standing in for the admission listener |
| `NewWireGuardPlane(logger)`, `WireGuardInterface` (`vpn-wg0`) (`!fips`) | The client WireGuard plane over `tunnel.WireGuardClient`. `Prepare` makes a fresh key pair per admission and sends the public half; `Up` keys `vpn-wg0` with it (the key is zeroized whether or not the bring-up succeeds and never used twice), peers it with the lease's gateway key and endpoint (a host name is resolved), addresses it with the lease address and routes the lease's routes. The link is a kernel object, so it outlives the command and `disconnect` removes it by name. A lease it cannot use is `ErrLeaseUnusable`; `Up` without a prepared key is `ErrNotPrepared` |
| `NewMASQUEPlane(certificate, roots, logger)`, `MASQUEInterface` (`vpn-masque0`) | The client MASQUE CONNECT-IP plane (RFC 9484, `connect-ip-go` over quic-go). `Up` dials the lease's template authority over HTTP/3 with the device certificate (TLS 1.3, the gateway verified against `roots`), opens the CONNECT-IP session, requires the gateway to assign the lease address (`ErrAddressNotAssigned`) and waits for its routes, then opens `vpn-masque0` with the lease address and routes and pumps packets both ways. A non-2xx answer is `ErrSessionRefused{Status}`; a gateway that cannot be reached, or that ends the session during setup, is `ErrGatewayUnreachable`; a template with variables, a non-https template or a bad address or route is `ErrLeaseUnusable`; a second `Up` while a tunnel is held is `ErrAlreadyConnected`. The TUN dies with the process, so the tunnel lives only in the process that connected; a session the gateway ends closes the TUN (`vpn.masque.session.ended`) |
| `cli.ExitError{Code, Err}`, `cli.ExitCode(err)` (`pkg/cli/exitcode.go`) | The exit-code plumbing: `cmd/platformctl` exits with the code of an `ExitError` in the error chain and 1 for every other failure |

### Not implemented

| Identifier | Package | State |
|---|---|---|
| The gatewayd assembly of `VPNRuntime`: the planes, the listener's TLS and a `FactorVerifier` | `pkg/sdn/gateway/commands` | gatewayd refuses a configured `management_vpn` with `ErrRuntimeMissing` |
| A PIV `FactorSigner` | `pkg/vpn/agent` | `--factor piv` is refused before the gateway is dialled |

## 2. Invariants

- **Every step fails closed.** An unreachable verifier, an unloaded posture
  policy, a factor check that errors, a full pool — each is a refusal with its
  own typed error, never an admission with a warning.
- **No lease without all five steps** on a fresh session; renewal repeats
  attestation and posture, and repeats the person factor when
  `RequirePersonFactor.OnRenew` is set.
- **No credential in the clear**: the admission listener is mTLS-only; the
  person factor is a signature over the session nonce, never a shared secret in
  a request body.
- **Lease bounds**: `LeaseTTL` ∈ [5m, 24h], `RenewWindow` < `LeaseTTL`; a renewal
  before `ExpiresAt − RenewWindow` is refused with `ErrRenewalNotOpen` (the window is
  enforced at runtime, not only validated); a lease
  past `ExpiresAt` is revoked by the service's own ticker even if the datapath
  process is unreachable (the peer removal is retried, the lease is already
  dead).
- **One lease per device per tenant**; a second admission for the same device
  revokes the first (a lost laptop that comes back online cannot keep a session
  open beside the replacement).
- **Zones are the zone matrix's**: the lease's `Zones` ⊆ `Config.AllowTo`
  and, when the peer's enrolment
  names zones, ⊆ those; the `wireguard` process enforces them through the
  compiled zone matrix, the same object the OVS flows and the trusted proxy use.
- **A lease is revoked once**: a second `Revoke` is `ErrLeaseNotFound` and changes nothing; concurrent renew/revoke resolve to revoked. Every multi-step lease operation for one (tenant, device) — admit's find/replace/allocate/install/put, renew's get/verify/put, revoke and the expiry sweep — runs under a per-device lock (`keyLock`), so concurrent admissions cannot both see "no lease" and orphan a peer. Lock order is `enrolGate` before a device lock, never the reverse. Revocation and orphan address reclaim are serialized by the enrolment gate: every revoke path (renew, revoke, the expiry sweep, admit's replacement, the enrolment sweep) holds `enrolGate`, and reclaim holds it for writing across its lease and allocation snapshots and its releases, so reclaim never sees an address between its lease's deletion and its release, and never releases an address another gateway took from the shared pool after a revocation freed it.
- **Ordering**: the address is allocated before the peer is installed and
  released after the peer is removed. A failed install removes what the plane may
  hold and releases the address; when that removal fails too, the address stays
  held until a later sweep has removed the peer.
- **FIPS**: `DataPlaneWireGuard` and `wireguardPlane` live in `//go:build !fips`
  files; the `fips` build has no WireGuard symbol at all.

## 3. Error semantics

Every error is a type of its own. The status is the one the admission listener
answers with (`refusalRules` in `wire.go`).

| Error | When | Listener status |
|---|---|---|
| `ErrPeerRefused{Reason}` | `calleradmission.Decision.Admitted == false` | 401 (`ReasonUntrustedIssuer`, `ReasonNoIdentity`), 403 otherwise |
| `ErrPeerNotEnrolled{TenantID, DeviceID}` | the identity passed but the control plane has not enrolled the device | 403 |
| `ErrZoneNotAllowed{Zone}` | a requested zone is outside `allow-to` or the enrolment | 403 |
| `ErrNonceUnknown` | the nonce was not issued, was used or has expired | 401 |
| `ErrAttestationFailed{DeviceID, Reason, Cause}` | the verdict is not passed or not cryptographic, or the verifier returned an error | 403 |
| `ErrPostureViolation{Violations}` | the posture policy names a violation | 403, violations listed by rule name only |
| `ErrPostureUnavailable{TenantID, Name, Cause}` | the posture policy is missing, does not compile or cannot be evaluated | 503: a refusal, not a bypass |
| `ErrPersonFactorRequired` | no factor presented and the policy requires one | 401 |
| `ErrPersonFactorInvalid{FactorName, Cause}` | the factor's assertion failed | 401 |
| `ErrPoolExhausted{Pool, Cause}` | the pool gives no address | 503 |
| `ErrDataPlaneUnavailable{Kind, Reason, Cause}` | the plane's process is unreachable, or the kind is absent in this build | 503 |
| `ErrDataPlaneNotStarted{Kind}` | the plane is not started | 503 |
| `ErrPeerKeyInvalid{Kind, Reason}` | the lease lacks the client material the plane binds a peer with | 400 alone; an admission wraps it in `ErrDataPlaneUnavailable`, so the client gets 503 |
| `ErrPeerConflict{Kind, LeaseID, Existing, Reason}` | the plane already holds the key or address for another lease | 409 alone; an admission wraps it in `ErrDataPlaneUnavailable`, so the client gets 503 |
| `ErrLeaseStoreUnavailable{Cause}` | the lease store could not be read or written | 503 |
| `ErrRevocationNotRecorded{LeaseID, Cause}` | neither the journal nor the control plane took a revocation; wrapped by `ErrLeaseStoreUnavailable` | 503 |
| `ErrLeaseExpired{LeaseID}` | renewal after `ExpiresAt` | 410 |
| `ErrRenewalNotOpen{LeaseID, OpensAt}` | renewal before the renew window | 409 |
| `ErrLeaseNotFound{LeaseID}` | unknown, already revoked or another device's lease | 404 |
| `ErrInvalidRequest{Field, Reason}` | a malformed body or field | 400 |
| `ErrNotStarted` | the service is not running | 503 |
| `ErrAlreadyStarted` | a second start | none: a caller error |
| `ErrDepsMissing{Dep}` | a missing dependency at build | none: the service is not built |
| `ErrInvalidConfig{Field, Reason}` | the configuration is refused (§5) | none: startup refusal |
| `ErrInvalidEnrolment{Index, Reason}` | a delivered enrolment set is malformed (empty tenant or device, a duplicate) | none: the desired-config apply fails |
| `ErrPosturePolicyInvalid{TenantID, Name, Reason}` | a tenant module does not parse, compile or declare `vpn.posture` | none: the control plane answers `InvalidArgument` (`ErrInvalidPosturePolicy`), and on the gateway the tenant is refused |
| `ErrLeaseNotRestored{LeaseID, Reason, Cause}` | `Restore` dropped a lease | none: logged at start |
| `ErrListenerBind{Address, Cause}` | the listener cannot bind `Config.Listener` | none: the gateway rolls the service and planes back |
| `ErrListenerTrust{Cause}` | the device-identity anchor yields an error or no pool | none: the handshake fails and no handler runs |

On the admission listener each of these reaches the client as a `RefusalClass`
(`RefusalOf`, [api.md](api.md) §5, which has the full class and status table):
the `calleradmission` reason for `ErrPeerRefused`, otherwise the error's
kebab-case name (`posture-violation`, `pool-exhausted`, `renewal-not-open`, …).
`ErrDataPlaneNotStarted` shares `data-plane-unavailable` and `ErrPeerKeyInvalid`
shares `invalid-request`. A plane that refuses a peer during an admission is
wrapped in `ErrDataPlaneUnavailable`, which `RefusalOf` matches first, so the
client then sees `data-plane-unavailable` (503) and not the 400 or 409 of
`ErrPeerKeyInvalid` or `ErrPeerConflict`. The client turns the class back into `RefusedError`
and its exit code.

## 4. Posture

The report holds only what the client agent collects. A policy must not assume
anything else:

| Fact | Source | Status |
|---|---|---|
| Secure Boot enabled, setup mode, efivars availability | `pkg/uefi.ReadSecureBootStatusFromDir` | collected |
| IMA available / enabled / policy loaded; measurement log digest | `pkg/ima.NewReader` | collected |
| Full-disk encryption present on the root volume | sysfs: the root mount's block device (`/proc/self/mountinfo`; the source device for an anonymous device number; for btrfs, every member device the filesystem lists under `/sys/fs/btrfs/<fsid>/devices/`, since the mount names only one) is a device-mapper target whose `dm/uuid` starts `CRYPT-LUKS`, directly or under other layers through `slaves/` (LVM on LUKS, RAID on LUKS). Every path down to the physical devices must pass through a LUKS mapping: one plain member of an LVM group, RAID array or btrfs filesystem makes the root unencrypted, and so does a btrfs root whose filesystem is not found in sysfs or a part of the device tree that cannot be read (fail closed) | collected |
| Agent version, OS release, kernel release | the agent binary and `/etc/os-release`, `uname` | collected |
| Patch level, EDR presence, screen-lock policy | — | not collected |

The OPA input is the JSON form of `PostureReport` plus the
`VerdictSummary` (§1);
the policy lives beside `pkg/policy/opa/policies/host.rego` as
`vpn_posture.rego` and is tenant-overridable through the posture-policy CRUD in
[api.md](api.md). The engine's `Violation` list is the refusal reason;
`EvaluationResult` without violations admits.

## 5. Configuration

Gateway config, `gateway.management_vpn`: `enabled` beside the core
`vpn.Config` keys, inlined. Key names are hyphenated like the rest of the
gateway section. The `wireguard.*` and `masque.*` keys are parsed and
validated per offered plane (`Config.Validate`). The `wireguard` process builds
the hub plane from `wireguard.*`; nothing builds a plane from `masque.*` (§1).

| Key | Type | Default | Notes |
|---|---|---|---|
| `enabled` | bool | `false` | |
| `listener` | `{bind-host, port}` | `""`, `4433` | admission listener, mTLS-only; the host-filter inventory learns it from here |
| `data-planes` | list of `wireguard \| masque` | `[masque]` | `wireguard` refused under `fips` |
| `wireguard.listen-port` | int | `51820` when `wireguard` is offered | 1-65535. `!fips` only: set without `wireguard` in `data-planes` (always so under `fips`) it is refused |
| `wireguard.key-ref` | string (secret reference) | none | The secret reference the host's secret resolver turns into the hub's 32-byte private key; the configuration never carries the key. `!fips` only: the `wireguard` process builds no plane while it is unset |
| `wireguard.address` | prefix | none | The hub's pool gateway prefix on its interface (for example `198.18.8.1/24`). `!fips` only: the `wireguard` process builds no plane while it is unset |
| `masque.template` | string | required when `masque` is offered | RFC 9484 §3 URI template: an absolute `https` URL with a host and a path. IP flow forwarding (`{target}`/`{ipproto}` variables) is not offered: the proxy carries whole IP packets, so the template takes no variables |
| `masque.routes` | prefixes | required when `masque` is offered | Advertised to an admitted client as RFC 9484 §4.6 address ranges. At least one is required — a client may send only to an advertised range, so a session with no route can carry nothing |
| `pool` | IPAM pool name | required | `Allocator.GetPoolByName` |
| `lease-ttl` | duration | `8h` | [5m, 24h] |
| `renew-window` | duration | `30m` | > 0 and < `lease-ttl` |
| `require-person-factor` | `{on-admit, on-renew}` | `{true, false}` | A section that sets neither, or both to `false`, gets `on-admit: true` |
| `posture-policy` | name | `vpn_posture` | tenant override via API |
| `allow-to` | zone names | required | The zones an admitted client may be given |
| `nonce-ttl` | duration | `2m` | how long an issued challenge may be answered; single-use. > 0 and ≤ `lease-ttl` |

`masque` is the default plane, so a section that names no data planes still
needs `masque.template` and `masque.routes`. Each plane's keys are refused when
that plane is not in `data-planes`, rather than silently ignored. Every refusal
is an `*ErrInvalidConfig` naming the key:

| `Field` | Cause |
|---|---|
| `listener.port` | outside 1-65535 |
| `data-planes` | a kind this build does not offer, or a kind listed twice |
| `pool` | missing |
| `lease-ttl` | outside [5m, 24h] |
| `renew-window` | negative, or not shorter than `lease-ttl` |
| `nonce-ttl` | negative, or longer than `lease-ttl` |
| `allow-to` | empty, or holds an empty zone name |
| `wireguard.listen-port` | set while `wireguard` is not offered (every `fips` build), or outside 1-65535 |
| `wireguard.key-ref` | set while `wireguard` is not offered (every `fips` build) |
| `wireguard.address` | set while `wireguard` is not offered (every `fips` build) |
| `masque` | `masque.template` or `masque.routes` set while `masque` is not offered |
| `masque.template` | missing; not a URI template; has variables; not an absolute `https` URL with a host; no path (RFC 9484 §3) |
| `masque.routes` | empty, or a prefix that is not valid (RFC 9484 §4.6) |

The WireGuard server key is a reference, never a value: the gateway's secret
resolver (`buildSecretResolver`) resolves it. The MASQUE TLS identity is not a
configuration key; `MASQUEConfig.TLS` carries it. The WireGuard hub resolves its key reference through `tunnel.KeyProvider` once at
`Up`, hands the material to the kernel and zeroizes it; only the derived
public key stays in memory, and it is what an admission response advertises.

## 6. Persistence

`pkg/vpn` stores enrolled peers, posture policies and leases as `VPNPeer`, `VPNPosturePolicy` and `VPNLease` records in the platform store,
keyed by `<tenant>/<device>`, `<tenant>/<name>` and
`tenant/<tenant>/vpn/lease/<lease-id>`. Two keys that hash to the same record ID
are refused (`ErrKeyCollision`) rather than overwriting each other. A lease
record also names the gateway that issued it, which is the only gateway that
may rewrite or delete it.

The gateway keeps only an in-memory
projection it rebuilds from the control plane on start (desired-config pull),
and a journal of the revocations the control plane has not yet taken and the
admissions whose PUT may have landed without an answer, which keeps both out
of that rebuild.
Every admission, renewal and revocation is written to the control plane before
the projection, so a write the control plane refuses fails the operation; a
failed admission is deleted from the control plane again. A revocation that
neither the journal nor the control plane can record is refused and leaves
the session in place, so a restart cannot reinstate a session the gateway had
torn down. A gateway that cannot reach the control plane
at start refuses to start rather than run on an empty projection, and stopping
keeps the records, so the next start reinstates the sessions that have not
expired. No client secret is ever persisted. The lease stores the client's WireGuard
public key and the SHA-256 fingerprint of the mTLS client certificate the
admission ran under; the MASQUE plane binds a session to a lease by
reproducing that fingerprint, so no session identifier has to be issued,
carried or revoked separately.

## 7. Test strategy

- **Unit** (`pkg/sdn/gateway/services/vpn`): every pipeline step with fakes —
  refused peer, failed verdict, posture violation, posture engine unavailable,
  missing/invalid factor, pool exhausted, datapath failure releases the address,
  lease expiry revokes, second admission revokes the first, FIPS config refusal
  (both tag variants compile). Injected clock; no `time.Sleep`.
- **Data planes** (unit, no `CAP_NET_ADMIN`): the WireGuard plane against a
  hub fake — the peer's allowed address is exactly the lease address, a
  kernel refusal is reported, a removal the kernel refused keeps the lease
  mapped; the MASQUE plane against a real in-process CONNECT-IP round trip
  over loopback QUIC with a throwaway mTLS CA — the assigned address and
  advertised routes a client sees, a packet each way, a session refused for a
  certificate no lease was admitted under, a packet sourced from another
  address dropped, revocation and reconnection closing the previous session.
  The tunnel package tests the hub and the TUN device against netlink and
  wgctrl fakes.
- **Unit, admission listener**: a real TLS 1.3 listener on `127.0.0.1:0`
  with a throwaway CA — each verb for a valid device certificate, another
  device's lease answering not found, a handshake refused for no certificate,
  a foreign CA, an expired certificate, or an anchor that fails or yields no
  pool; a malformed body as a typed 400; shutdown releasing the port with no
  serving goroutine left. The gateway tests open the listener with the
  service, release its port on stop, and roll back on a port already taken.
- **Control plane**: `pkg/vpn` against an in-memory store; each transport's
  route, opcode and tool table pinned against `VPNService_ServiceDesc`; one
  error table (`vpnServiceErrorCases`) pins the gRPC code and the QUIC status of
  every `pkg/vpn` error, so the transports cannot drift apart. `make test-vpn`
  runs these, `make coverage-vpn` reports their coverage.
- **Lease record** (unit, in memory): `pkg/vpn` records, releases and sweeps
  a gateway's leases and serves them in that gateway's section only;
  `Restore` reinstates a recorded lease and drops one it can no longer give
  (expired, data plane, zones, address, data-plane refusal); the gateway
  rebuilds its projection from a seeded control plane, revokes a restored
  lease whose peer was withdrawn, writes every change through, refuses to
  start when the control plane is unreachable and keeps the records on stop;
  a revocation the control plane refused stays out of a second gateway
  started over the same journal, and an unreadable journal refuses the start;
  a revocation that neither the journal nor the control plane records keeps
  the lease, its peer and its address, and a restart agrees with it; a
  lease `Restore` drops is deleted before its hosted peer is removed, so a
  drop the store could not record keeps the peer with the lease; a peer
  removal that fails at a revoke, a drop or an admission rollback is owed to
  the next `Sweep` and the address stays held until the peer is gone; an
  admission whose PUT committed but failed, or whose projection refused it
  after the PUT, is deleted again and stays out of a restart's rebuild;
  the gateway-facing lease routes refuse another gateway's record.
- **Benchmarks** (`make bench-vpn`): the two steps every desired-config pull
  repeats per gateway — `BenchmarkDesiredVPN` renders the `vpn` section from
  the store, `BenchmarkSetEnrolments` applies the enrolment set on the gateway
  (validation, per-peer zone refusal, the lease sweep) — each at 100 and 1000
  peers.
- **Integration, control plane** (`test/integration/vpn/`, `make
  integration-test-vpn`): the CLI and the REST, gRPC, QUIC, MCP and Unix SDK
  adapters run the same peer and posture-policy lifecycle against platformd;
  a node without the control plane must refuse every verb.
- **Not covered**: no integration test runs an admission through `gatewayd`.
- **Fault injection seams**: `Deps` interfaces; the datapath fake can refuse,
  hang (context-bounded) or succeed. `DatapathPeers` stands in for the child:
  the tests answer with every refusal class, an unknown class and an RPC
  error, and `pkg/sdn/gateway/ipc` runs `DatapathPlane` over a real socket to
  a `PlaneHost`, to a missing socket and as a caller the policy refuses.

## 8. Observability

Log events (structured): `vpn.admit`, `vpn.refuse`, `vpn.renew`, `vpn.revoke`
and `vpn.lease.expire`. `vpn.refuse` carries `device`, the refusal `reason`
class (`RefusalOf`, [api.md](api.md) §5) and, for a posture violation, the violated `rules`. It never
carries a policy refusal's error text, which can hold the policy's identity
list. Only a refusal the gateway caused (a 5xx class: the lease store, a data
plane or the posture engine is down) adds `error`, naming the failing
dependency. `Sweep` logs `vpn.lease.expire` (`lease`, `device`, `expired_at`)
before the `vpn.revoke` with reason `expired`.
The planes add `vpn.wireguard.peer.{install,remove}`,
`vpn.masque.{start,stop}`, `vpn.masque.peer.{install,remove}`,
`vpn.masque.session.{open,close,refused,assign,routes,write}`,
`vpn.masque.serve`, `vpn.masque.device.write` and `vpn.masque.packet.dropped`,
and `vpn.wireguard.peer.reconcile.remove`. The plane host adds
`vpn.plane.peer.expire` and `vpn.plane.peer.expire.failed`. Messages of the
listener, the restore and the enrolment sweep start with `vpn.listener`,
`vpn.restore` and `vpn.enrolment`. The client agent logs
`vpn.lease.state.save` when a renewed lease cannot be recorded, and its MASQUE
plane `vpn.masque.session.ended`, `vpn.masque.tun.close` and
`vpn.masque.conn.close`.
Metrics come from the `vpn` telemetry section through the gatewayd collector
(`pkg/sdn/gateway/metrics.go`), so they and the control plane's
`GetStatus` always agree. Each carries the `gateway` label and is absent
while the service is not running on the gateway:

| Series | Type | Counts |
|---|---|---|
| `gatewayd_vpn_leases_active{data_plane}` | gauge | active leases per data plane |
| `gatewayd_vpn_admissions_total{outcome}` | counter | `admitted` and `refused` decisions |
| `gatewayd_vpn_revocations_total{reason}` | counter | revoked leases by `RevokeReason` (`expired`, `operator`, `attestation-failed`, …); a revoke the journal did not record is not counted |
| `gatewayd_vpn_posture_violations_total{rule}` | counter | each posture rule that refused an admission or a renewal (`posture-missing` and `denied` included); past 64 distinct rule names the rest count as `other`, so a tenant policy cannot grow the label set; an engine failure is a refusal, not a violation |
| `gatewayd_vpn_reattest_duration_seconds` | histogram | how long a renewal's re-attestation took to verify, passed or failed (buckets 5ms–10s); the admission attestation is not a re-attestation |

`vpn.Health()` carries the same counts (`Revocations`, `PostureViolations`,
`Reattest DurationHistogram`), counted lock-free in
`services/vpn/meters.go`. Audit: the identity decision of
each admission goes to the `calleradmission.Auditor` sink
(`RecordAdmission`). The later
steps are logged and counted, not audited. The gateway telemetry snapshot carries a `vpn`
section (`VPNState`, §1): admission and refusal counts, the last refusal's
error text, enrolled peers, leases per data plane, every lease, the tenants
whose posture policy is refused, the peers refused from the enrolment set
(each also logged once per set as `vpn.enrolment: peer refused`), and the
revocation, posture-violation and re-attestation counts above
(`revocations`, `posture_violations`, `reattest` in the API).
