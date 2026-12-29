# Device Identity, Profiles and Inventory — Architecture

> **Status: NORMATIVE** · Scope: `pkg/device/`, `pkg/device/entities/`, `pkg/device/dao/`, `pkg/storage/quicbaas/device*.go`, `pkg/storage/quicbaas/qrdb_device*.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

A machine that has never booted has no identity, and a machine that has booted
cannot be trusted to tell you what it is. Zero-touch provisioning therefore has
to answer two questions in the wrong order:

1. **Before the machine exists on the network**, what configuration should it
   get, and what is it allowed to reach?
2. **When the machine appears**, is it the machine that record was written for?

The device feature is the answer to both. A **profile** is the pre-boot record
— written by an operator, keyed to a hardware identity that does not exist on
the wire yet. A **device** is the post-enrollment record — what actually
showed up, with its TPM keys and its lifecycle state.

The failure this prevents is the obvious one: matching a booting machine on
something it asserts about itself. A MAC address is asserted. A serial number
is asserted. A TPM endorsement key certificate is not — it was burned in by
the TPM vendor and signed by a CA that neither the machine nor the operator
controls.

## 2. The shape chosen

**Three nouns, three services, one datastore.**

| Noun | Type | What it is |
|---|---|---|
| **Template** | `entities.DeviceTemplate` | A reusable blueprint: a full platform config as raw YAML bytes, plus default match rules and BMC settings. Not bound to any machine. |
| **Profile** | `entities.DeviceProfile` | The pre-boot record for one machine class or one machine: identity keys (`EKSerial`, `EKCert`, `MACAddress`), match rules, per-phase network configuration, and the merged platform config to deliver. |
| **Device** | `entities.Device` | The post-enrollment record: TPM EK certificate, attestation and signing public keys, event log, switch/port placement, and a lifecycle `State`. |

`TemplateService.ToProfile` is the transition from template to profile;
`ProfileService.AssignToDeviceWithEK` is the transition from an unbound
profile to one nailed to a specific hardware identity. Enrollment creates the
`Device`.

**Identity resolution is priority-ordered, not best-effort.**
`DeviceProfileDAO.FindConfigForDevice` tries, in order: exact EK serial, exact
MAC address, then the MAC prefix rules. The order is the security property — the
unforgeable identifier is consulted first, and the guessable ones only after
it misses.

### 2.1 Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Match booting machines on MAC address only** | A MAC is software-settable. Any machine on the provisioning segment could claim any profile, including one carrying a control-plane configuration. EK serial is tried first for exactly this reason, and `EKCert` exists so the match can be verified cryptographically rather than by string equality. |
| **Let the machine declare its own role or profile at boot** | That makes the configuration a request rather than an assignment, and a compromised installer image would ask for the most privileged profile. Roles come from the profile record, which the operator wrote before the machine booted. |
| **Store only the EK serial, not the certificate** | A serial number is a string; comparing strings proves nothing about the key. `DeviceProfile.EKCert` holds the PEM certificate so pre-enrollment config delivery can compare the presented EK's public key against a prestaged certificate. Prestaging is optional and its absence degrades to serial/MAC matching — see the scope fence in §7. |
| **One combined "device record" covering pre-boot and post-boot** | The two records have different authors and different trust levels. A profile is operator-authored and may exist for a machine that never boots; a device is enrollment-authored and only exists because a machine presented keys. Collapsing them would let enrollment data overwrite operator intent. |
| **Free-form device status strings** | Lifecycle transitions gate network placement — quarantine and suspension are enforcement actions. `DeviceState` is a closed set with an explicit transition table (`allowedTransitions`) and `ErrInvalidTransition`, so "revoked → activated" cannot happen by assigning a string. |
| **A pluggable storage backend abstraction** | `Datastore` wraps `quicbaas.Storage` and nothing else; its doc comment states *"QuicBaaS is the implicit and only supported backend."* A second backend would mean a second correctness surface for records that gate network access. |
| **Snowflake IDs for devices** | `device.NewID()` deliberately composes a 21-bit time prefix with a 32-bit process counter so every id fits inside JavaScript's 2^53 safe-integer range. A 64-bit snowflake would round-trip incorrectly through a JavaScript client's `JSON.parse` and break subsequent GET/PUT/DELETE by id. |
| **An index for profile lookup** | Every `Find*` on `DeviceProfileDAO` pages the whole entity set and filters in Go (`pkg/storage/quicbaas/device_profile.go`, `qrdb_device_profile.go`). This is O(n) per lookup and is documented as such in [engineering.md](engineering.md) §6 rather than hidden — the profile count is operator-scale, not machine-scale. |

## 3. Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Device service (CRUD, serial/hostname lookup) | `pkg/device/service.go` | this repo |
| Profile service (CRUD, matching, assignment) | `pkg/device/profile_service.go` | this repo |
| Template service (CRUD, template → profile) | `pkg/device/template_service.go` | this repo |
| Entities and lifecycle state machine | `pkg/device/entities/` | this repo |
| DAO interfaces | `pkg/device/dao/types.go` | this repo |
| DAO implementations | `pkg/storage/quicbaas/device*.go` (raw keys) and `qrdb_device*.go` (indexed); `quicbaas.Factory` chooses | this repo |
| Datastore factory | `pkg/device/datastore.go` | this repo |
| ID minting | `pkg/device/id.go` | this repo — `NewID()`. Device ids are minted only by `Service.Create` and `Register`; profile and template ids are minted by `CreateProfileFromTemplate` and by the transports' create handlers |
| SDN callback contract (`SDNIntegration`) | `pkg/device/sdn_integration.go` | this repo — **interface only, see §7** |
| REST CRUD + mTLS profile/activate handlers | `pkg/webservice/v1/device/`, `pkg/webservice/v1/router/device.go` | this repo |
| Bootstrap-seeder REST handlers | `pkg/webservice/v1/rest/device/` | this repo |
| gRPC `DeviceService` | `pkg/api/grpc/proto/device.proto` | this repo |
| QUIC device opcodes and handlers | `sdk/go/wire/quicwire/protocol.go`, `sdk/go/wire/quicwire/device_profile_opcodes.go`, `pkg/api/daemon/quic_device_handlers.go` | this repo |
| MCP device, profile and template tools | `pkg/api/mcp/device_tools.go`, `device_profile_tools.go`, `device_template_tools.go`, `tools.go` | this repo |
| SDK client | `sdk/go/services/device/client.go` | this repo |
| **The storage engine underneath** | `quicbaas.Storage` | **go-quicbaas** — consumed through its SDK |
| **Bridges, ports, flows, VLAN programming, port authentication** | `pkg/sdn/` — [`docs/sdn/`](../sdn/) | this repo, **separate feature** |
| **Physical switch port VLAN moves** | `pkg/switch/` — [`docs/switch/`](../switch/) | this repo, **separate feature** |
| **Attestation verification and quarantine decisions** | `pkg/attestation/` — [`docs/attestation/`](../attestation/) | this repo, separate feature |
| **Pre-enrollment config delivery, nonces, remote Secure Boot signing** | `pkg/provisioning/configdelivery/` | this repo, separate feature |
| **vTPM bundles bound to a profile** | `pkg/vtpm/` — [`docs/vtpm/`](../vtpm/) | this repo, separate feature |
| **BMC enrollment ceremony** | `pkg/bmc/` — [`docs/bmc/`](../bmc/) | this repo, separate feature (its outcome is stamped onto `Device.BMCEnrollment`) |

Transport mechanics — the six-transport model, the QUIC category-opcode table,
status-byte vocabulary and the authorization catalogs — live in
[`docs/daemon/api.md`](../daemon/api.md) and are not repeated here.

## 4. Data flow

### 4.1 Pre-boot: writing the record before the machine exists

```
operator                     control plane
   │
   ├─ device profile create ──▶ CreateProfile
   │    --ek-cert <PEM>          └─ ParseEKCertPEM validates at the boundary
   │    --config-file <yaml>     └─ config stored as JSON bytes on the profile
   │
   └─ device profile assign ──▶ AssignProfileToDevice
        --device <id>            └─ EK serial + EK cert derived from the
        or --ek-serial/--mac        registered Device record, or supplied
                                    explicitly; Assigned = true, AssignedAt set
```

Nothing here touches the machine. The profile is durable operator intent.

### 4.2 Boot: the machine asks who it is

```
booting machine ──▶ provisioning listener (bind-host in the provisioning zone)
  on the           GET /api/v1/platform/devices/config?mac=…  or  ?serial=…
  provisioning        │
  VLAN                └─ HandleGetConfig
                           1. FindByMACAddress (MAC prefix rules)
                           2. FindBySerial (serial prefix rules)
                           3. FindMatchingProfile (every match rule)
                           └─ hit ⇒ the profile's config as YAML; miss, or a
                              profile with no config ⇒ 404;
                              neither mac nor serial ⇒ 400 ErrMissingDeviceIdentifier
```

The boot fetch uses match rules only: it does not consult a profile's own EK
serial or MAC address. The operator's query by identity is `FindConfigForDevice`
(`DeviceService.FindConfigForDevice` on gRPC/QUIC/MCP/Unix/embedded,
`GET /api/v1/device/profiles/find-config` on REST): scope-gated
`device:read`, EK serial first, then exact MAC, then the MAC prefix rules. Both
resolvers search **across all tenants** — a machine at boot does not know its
tenant, which is stated in the `FindConfigForDevice` doc comment. That is a
deliberate widening and it is why EK-serial precedence matters in the operator
query: the first lookup is the one that cannot be spoofed.

Once a device is registered, a third resolver answers "which profile is this
device's": `ProfileService.FindProfileForDevice`. It takes the profile whose EK
serial is that of the EK certificate on the device record, else a profile whose
match rules fit the device's serial and model, else `ErrNoProfileForDevice`.

Its answer may be another device's profile, since a match rule fits many
devices, so it never releases a configuration. `GET /api/v1/device/configuration`
uses `ProfileService.FindBoundProfile`, which takes only a profile whose EK
certificate has the public key of the one on the device record. An enrollment
whose EK the platform verified against a profile (the PXE binding check)
records that profile on the device (`Device.ProfileID`), and it is the one
served. Once that profile is gone or no longer holds the key, the device is
bound to no profile: another one with the key does not take its place. For a
device without such a record a single profile with the key is served, and
several are refused with `ErrAmbiguousProfileForDevice`.

**The boot fetch is unauthenticated by design, and its listener is its trust
boundary.** Its caller is a machine still booting, with no credential
yet. So the route is mounted only on a webservice whose `surface` is
`provisioning` — never on the `full` or `edge` surface, and on no other
transport. A general listener answers it with the same 404 as a route that
does not exist. The provisioning listener refuses to start unless its
`bind-host` is a literal address inside the provisioning zone that
`sdn.environment` numbers (`ValidateProvisioningSurface`), so the only
machines that can reach it are on the isolated provisioning VLAN, where the
provisioning-zone flows admit them. Binding an address is not by itself
isolation — Linux answers for a local address on any interface — so the
zone's flows are the other half of the boundary. The route answers by MAC or
serial; the delivery path that authenticates its caller is in
[`docs/provisioning/engineering.md`](../provisioning/engineering.md) §3. The
listener's configuration is in [`docs/web/user.md`](../web/user.md).

### 4.3 Enrollment: the device record appears

TPM attestation produces the EK certificate, attestation key and event log; a
`Device` is saved with `State = registered`. The lifecycle from there is a
closed state machine:

```
unknown → registered → installing → installed → activated → attested
```

The full table is `allowedTransitions` in `pkg/device/entities/device.go`:

| From | To |
|---|---|
| `unknown` | `registered` |
| `registered` | `installing`, `activated`, `quarantined`, `suspended`, `revoked` |
| `installing` | `installed`, `quarantined`, `suspended`, `revoked` |
| `installed` | `activated`, `quarantined`, `suspended`, `revoked` |
| `activated` | `attested`, `quarantined`, `suspended`, `revoked` |
| `attested` | `quarantined`, `suspended`, `revoked` |
| `quarantined` | `attested`, `suspended`, `revoked` |
| `suspended` | `attested`, `quarantined`, `revoked` |
| `revoked` | none (terminal) |

`registered` may go straight to `activated` for machines with no install
step. `quarantined` and `suspended` both carry `PriorState` and the port's
placement, `PriorZone` or `PriorPortClass`, on the `Device`. Remediation puts
the port back where it was; with no placement recorded the restore is refused
(`ErrNoRestoreTarget`) rather than guessed. The state becomes `attested`
unless the table lets `quarantined` move to the recorded `PriorState`.

Liveness is orthogonal to the lifecycle: enrolled nodes report a periodic
heartbeat (`POST /api/v1/device/heartbeat`, mTLS with the node's IDevID
identity — see [api.md](api.md) §Device heartbeat) that stamps
`Device.LastHeartbeatAt` and `UpdatedAt`, and `LastHeartbeatAddr` when the
peer address is known (`Service.RecordHeartbeat`). The state machine never moves on
a heartbeat, and a silent node keeps its state — staleness is a UI/alerting
signal, not an enforcement action.

### 4.3.1 The control plane is a device too

The control plane writes its **own** device record, from its own TPM, through
the same `device.Register` the ACME finalize hook uses. Everything else in this
document applies to it unchanged: it has a serial, an EK certificate, an
`attest_cert`, a lifecycle state, and a profile an operator binds to it.

Two facts make that possible without a second code path:

- The control plane already holds what an enrollment produces. Its own CA
  issued its IAK and IDevID certificates from its own TPM at platform identity
  completion, so `ControlPlaneRegistrar` reads them rather than driving ACME at
  a listener that is not up yet.
- Registration is find-or-create by product serial, so it runs on every start
  as a reconcile. A control plane with no record gets one; an existing record
  is updated from what the TPM and the CA hold now, its state is set to
  `registered`, and an empty value never erases a recorded one.

The record's author is therefore the machine itself, which is a weaker claim
than an enrollment the CA witnessed — and it is the correct one here, because
what the record asserts is *which TPM this control plane has*, and the platform
is reading that TPM directly rather than being told about it. What the record
does **not** assert is that the control plane is trustworthy; that is the
verdict the collector produces against it, on the same terms as every node.
See [`docs/attestation/architecture.md`](../attestation/architecture.md),
"The control plane is a device in its own registry".

### 4.4 Activation: identity becomes network access

`POST /api/v1/device/activate` is mTLS-authenticated; the device serial comes
from the client certificate, never from the body.

gRPC also declares `DeviceGRPCService.ActivateDevice`
(`pkg/api/daemon/device_grpc_service.go`). It takes the serial from the
request, looks up the device and its matching profile, and returns the
VLAN of the profile's post-enrollment network with `activation_status:
activated`. A revoked or suspended device is refused with
`FailedPrecondition`. It does not run the activation described below: no state
transition, no SDN or switch-port move.

The device side is platformd's `FetchProfileAndActivate`: it presents the
node's IDevID certificate and signs the TLS 1.3 handshake with the IDevID key
inside the TPM — the same client the heartbeat uses (`App.newIDevIDClient`,
[api.md](api.md) §Device heartbeat). No device private key leaves the TPM.
platformd calls it once enrollment has stored the IDevID certificate in the
TPM (`pkg/app/app.go`, the ACME enrollment path), trusting the control plane
through the platform anchor. It is the only activation an installed image
performs: `TestImageConfigsLeaveDeviceIdentityToPlatformd` (`pkg/arch`) fails
if a `configs/os` file calls the activation or heartbeat endpoint.

`TestDeviceActivation_IDevIDOverMTLS` drives a simulator IDevID through this
whole chain and asserts the port moves from enrolled to authorized.
`TestFetchProfileAndActivate_IDevIDOverMTLS` drives the same chain through
`App.FetchProfileAndActivate` — profile fetch, then activation — and asserts a
control plane whose certificate the platform anchor does not cover is refused
with the port left enrolled.

```
POST /api/v1/device/activate  (mTLS, serial from client cert)
   │
   ├─ SDNEnrollmentHook.LockSerial(serial)           SERIALIZE      → docs/sdn/
   │    held across the whole sequence; OnEnrollmentComplete takes the
   │    same lock, so a re-enrollment cannot replace the pending
   │    activation mid-flight
   ├─ SDNEnrollmentHook.PrecheckActivation(serial)   VALIDATE       → docs/sdn/
   │    no side effects: pending activation present, port resolvable
   │    (deferred to the device MAC when enrollment happened before any
   │    fabric attach). Returns an ActivationPlan reserving the EXACT
   │    pending-activation version, the policy built from it, and a
   │    value-copy snapshot of the switch VLANs; a zone mismatch is
   │    recorded on the plan (ExpectQuarantine), not an error
   ├─ prepareSwitchTransition(plan.VLANs())          VALIDATE       → docs/switch/
   │    no side effects: switch mapping, provisioning VLAN present and
   │    distinct (the one fail-closed revert target), manager
   │    resolvable — the switch itself is never touched; skipped for a
   │    quarantine plan
   ├─ SDNEnrollmentHook.ActivateDevice(plan)         COMMIT SDN     → docs/sdn/
   │    atomically consumes the plan's reserved pending-activation
   │    version (a replaced record is refused with
   │    ErrPendingActivationSuperseded — nothing applied), applies the
   │    plan's policy and transitions the port to authorized; the
   │    physical port has NOT been opened yet, so a slow or failed
   │    policy application admits no traffic
   └─ commitSwitchTransition(...)  ⇒ pkg/switch Manager.SetPortVLAN → docs/switch/
        COMMIT the physical port strictly AFTER enforcement — the
        admitted VLAN opens only onto an enforced datapath; every VLAN
        comes from the plan's snapshot, value copies taken at precheck,
        immune to later in-place mutation (the pre-move VLAN is read
        for logging and the already-on-trusted WARN only); a failed
        move actively reverts to the provisioning VLAN and verifies by
        read-back — SDN authorized, physical port closed, activation
        reinstated for retry; on success FinalizeActivation releases the
        reservation
```

The handler holds only the HTTP binding: the SDN enrollment hook is the
single implementation of activation, and the flow is validate-then-commit
on one immutable plan — the outcome cannot diverge from what the precheck
reported, because the plan fixes the policy, and the physical port is
opened only after the SDN policy is applied and enforced, so no fail-open
interval exists. The hook's typed errors map to HTTP statuses — no pending
activation and a still-unregistered port return 404 at the precheck, with
nothing changed anywhere (the client retries after attaching to the
fabric); a certificate that names no tenant is refused with 403
(`policy.ErrMissingTenantID`); a daemon with no SDN enrollment hook answers
500 (`ErrActivationNotConfigured`); a plan carrying a zone mismatch means quarantine — the physical
port is never moved to the admitted VLAN and the response reports
`"status":"quarantined"`; a superseded plan is a 500 with the switch never
touched (the device re-enrolled mid-request; a retry prechecks the current
record); an SDN failure is a 500 with the switch never touched; a failed
physical commit after a successful SDN activation is a 500 with the SDN
side authorized, the physical port reverted to the provisioning VLAN (or
reported indeterminate, below), and the pending activation REINSTATED — the client retries the whole
activation without re-enrolling; any other failure is a 500, never
swallowed. A quarantine policy always carries the quarantine VLAN —
the profile's failure-network VLAN, or its provisioning VLAN when no
failure network is declared — and none of the production ACLs; a quarantine
that would share the admitted VLAN is a contradiction and a profile with
neither VLAN cannot be quarantined, so both fail activation closed (500) at
the precheck. The engine refuses a quarantine-zone policy outright when it
has no zone flow manager (`ErrZoneEnforcementUnavailable`): the VLAN-direct
fallback cannot enforce isolation, so instead of a silent downgrade the
activation is a hard failure (500, physical port reverted per the contract
above) — never `200 quarantined` with the OVS port open.

The response reports only what happened: `ActivateDevice` returns a typed
`ActivationResult` (status, port, VLAN, zone read from the policy the engine
applied), and the handler builds the response (`status`, `vlan`,
`transitionedAt`) from it — so a quarantined
response carries the quarantine VLAN, never the admitted one. If the
quarantine policy was applied but the port could not be marked
`quarantined` in the state machine, the outcome is
`ErrQuarantineStateIndeterminate` (500, pending activation retained, the
datapath isolation left in place as the safe direction) — not a reported
quarantine.

The physical-switch failure contract is honest about SSH: the manager's
command sequences are not atomic, so a failed `SetPortVLAN` may still have
changed the VLAN. Fail-closed has exactly one meaning here — the
**provisioning VLAN** (the VLAN of the profile's enrollment network; a profile
without one refuses the physical move outright, and a profile whose
provisioning and admitted VLANs are equal is rejected at create/update on
every transport — HTTP 400 — and refused at activation — HTTP 500 —
because "closed" would otherwise mean "on the admitted VLAN"). On any switch
failure —
during the move or during a post-failure revert — the handler moves the
port to the provisioning VLAN and then **verifies by reading the port's
VLAN back**. Only a read-back showing the provisioning VLAN lets the plain
transition error (HTTP 500, port confirmed closed) stand. If the
read-back fails or shows any other VLAN, the response is
HTTP 500 with `ErrSwitchPortIndeterminate` — "physical port state
INDETERMINATE — operator action required" — logged at ERROR, because the
port may remain open on the admitted VLAN. A pre-move read that fails is a
switch failure too, and the port is not moved to the admitted VLAN. One that finds the
port already on the admitted VLAN is logged at WARN: the port state machine
and switch reality diverged.

Activations are serialized per device serial by the hook's own lock
(`LockSerial`), which `OnEnrollmentComplete` also takes: a concurrent
activation for the same device cannot pass the precheck mid-sequence and
later revert the winner's VLAN move, and a concurrent re-enrollment waits
instead of replacing the pending activation between the precheck and its
consumption. The plan's atomic consume (`ErrPendingActivationSuperseded`)
backstops the lock: even a caller that skips `LockSerial` can never
activate a pending-activation version it did not validate.

Two details matter operationally:

- `GET /api/v1/device/profile` reports the post-enrollment network as
  **`admittedNetwork`**. The `DeviceProfile` entity carries a
  `Networks map[string]*NetworkPhaseConfig` plus three name pointers —
  `EnrollmentNetwork` (default `"provisioning"`), `PostEnrollmentNetwork`
  (default `"admitted"`) and `FailureNetwork` (default `"quarantine"`).
- The switch name and port used by `prepareSwitchTransition` are read from the
  **request context**, not from the profile. `Device.SwitchName` and
  `Device.SwitchPort` exist on the device entity, but the activation handler
  does not read them from there. When either context value is absent the VLAN
  move is a no-op, and platformd sets neither value: its activation applies
  the SDN policy and moves no physical switch port. The switch steps above
  apply to a caller that puts both values in the context.

**Persistence.** Everything is stored through `quicbaas.Storage` as the entity
types `Device`, `DeviceProfile` and `DeviceTemplate`. Nothing in this feature
writes to the local filesystem.

### 4.5 Diskless boot: a proof is made on the connection that carries it

A diskless node proves two things on every boot ([api.md §4.6](api.md#46-diskless-boot-delivery)):
that it holds its IDevID key (`BootCertificate`) and that its TPM quote is
fresh (`BootDelivery`). Both proofs cover the TLS 1.3 exporter of the
connection they travel on (`provisioning.BootChannelNonce`), so a proof
relayed onto another connection fails. The derivation itself — label, size,
the TLS 1.3 requirement — is defined once, in the SDK
(`transport.ExportChannelBinding`), and `pkg/provisioning` delegates to it, so
the client and the daemon cannot disagree and the SDK never imports platform
packages (gatewayd links the SDK; [docs/gateway/](../gateway/)). That exporter exists only once the
connection is open, so the proof cannot be an input to the call. The SDK takes
a callback, `device.BootProofFunc`. Each transport connects, reads its own
connection's exporter, runs the callback, and sends the result on that same
connection. Transport-level plumbing is one SDK primitive,
`transport.WithChannelBinding`: a call option that carries the callback and
that each adapter honours or refuses.

| Transport | How the binding is the carrying connection's | Without a channel |
|---|---|---|
| REST | The bound call dials a dedicated TLS 1.3 connection (HTTP/1.1, no keep-alive), reads its exporter, and sends exactly one request on it. A second dial of that connection is refused (`ErrBoundConnectionReused`), so the request cannot leave on a pooled connection. | Not https: the SDK refuses. The daemon answers `409` (`FailedPrecondition`). |
| gRPC (TCP) | The adapter's credentials record each completed handshake; the binding interceptor waits until the client connection is `Ready` and binds to that handshake. If gRPC reconnects between binding and send, the daemon sees a different exporter and refuses the proof — the race fails closed (`PermissionDenied`), never open. | The daemon answers `FailedPrecondition`. |
| QUIC | One QUIC connection per client: the bound request is sent on it after its exporter is read. | The daemon answers `StatusInvalidRequest`. |
| Unix socket | No TLS. The SDK refuses with `*transport.ErrChannelBindingUnavailable` before anything is sent. | The daemon recognises the `unix` peer and answers `FailedPrecondition`. |
| MCP | Served over HTTPS or stdio; the tools hand the boot service no TLS channel. The SDK refuses the same way. | Both MCP service providers answer `ErrBootChannelRequired` without calling the boot service. |
| Embedded | In-process, so there is no TLS. The SDK refuses the same way. | — |

On the daemon, every transport derives the nonce with
`restdevice.BootChannel(state, transport)` before it calls `BootService`. A
connection with no TLS 1.3 exporter is refused there with the typed
`ErrBootChannelRequired{Transport}`, so **an empty nonce never reaches
`BootService`**. `BootService` then checks the certificate proof against that
nonce and requires the quote's nonce to equal it. A proof made for another
connection is the same `403` / `PermissionDenied` as any proof that does not
verify.

Rejected alternatives:

| Alternative | Why it was rejected |
|---|---|
| **Accept proof bytes from the caller** (`--signature`, `--evidence`) | Bytes computed before the call cannot cover the exporter of a connection that did not exist yet, so the daemon could only refuse them. The CLI takes a key (`--key`) and a quote program (`--quote-command`) and the transport runs them once connected. |
| **A nonce endpoint** | It adds a round trip, and the nonce still has to be tied to one connection; the exporter already is, with no server state to keep. |
| **Serving boot over Unix or MCP with some other nonce** | A Unix socket has no TLS session, and an MCP tool call reaches the boot service without one, so there is nothing to bind to. Refusing explicitly, with a typed error on both sides, is preferable to a weaker binding that looks equivalent. |

### 4.6 Operator Disable and Enable

An operator can cut a machine off and let it back on, but only through two
dedicated verbs — never by writing `state` through the generic update, which
refuses a lifecycle state for the reason §5 item 7 gives. Both verbs are
served by one `device.LifecycleService` behind every transport, and both
program the switch port **before** the record changes:

```
Disable(id, reason)                     Enable(id)
  device has a NetworkPortID? ─ no ⇒      device has a NetworkPortID? ─ no ⇒
    ErrDeviceNotOnFabric                    ErrDeviceNotOnFabric
  CanTransitionTo(suspended)? ─ no ⇒      state == suspended? ─ no ⇒
    ErrInvalidTransition                    ErrDeviceNotSuspended
  BlockPort (admin-down, DROP all)        quarantine-role zone? ─ no ⇒
  state = suspended                         ErrNoQuarantineZone
  reason = "operator: <reason>"           UnblockPort + quarantine zone flows
                                          state = quarantined
                                          reason = "operator: re-enabled;
                                                    awaiting re-attestation"
                                          collector.Refresh(id)  (best effort)
```

The SDN half is `PortEnforcer`, implemented by `policy.QuarantineManager`
(`OperatorSuspend`, `OperatorReadmit`); the device package only orchestrates.
Three rules shape it:

1. **Disable is enforced or refused.** It reuses the severe-violation path:
   the port is blocked and the device recorded `suspended`. On a control plane
   with no SDN policy engine, or for a device with no `network_port_id`, the
   call is refused (`ErrLifecycleUnenforced`, `ErrDeviceNotOnFabric`) rather
   than recording a state nothing enforces.
2. **Enable never vouches for the machine.** It re-admits the port to the
   quarantine zone and records `quarantined`; only a passing re-attestation
   restores the port placement recorded at suspension and moves the device
   out of quarantine (§4.3), through the same `HandleRestoreAttestation` that lifts any quarantine. If anything fails
   after the port is unblocked, the port is blocked again. The re-attestation
   request is best effort: a failed `Refresh` is logged, the response reports
   `reattestation_requested: false`, and the collector's scheduled cycle
   re-attests the machine.
3. **An operator disable shares `suspended`** with a severe violation. There is
   no separate `disabled` state; the `operator: ` prefix on `StateReason` is
   what tells the two apart.

The daemon configures the service only when the attestation quarantine
observer runs on SDN-OVS (`wireDeviceLifecycle`,
`pkg/daemon/commands/device_lifecycle_init.go`), because that observer's
manager is the one that restores a re-enabled device after it re-attests. On
any other control plane every transport answers `ErrLifecycleUnenforced`.

## 5. Trust boundaries

**Device identity is a trust boundary.** Specifically:

1. **The EK certificate is the root of the pre-boot binding.**
   `DeviceProfile.EKCert` is validated once, at every write seam, by
   `entities.ParseEKCertPEM` / `ValidateEKCertPEM` — gRPC, REST, QUIC, MCP and
   CLI all funnel through it, so a malformed certificate is rejected with the
   same typed error everywhere rather than being stored and failing later at
   the one moment it is load-bearing. An unparseable certificate can never
   match a presented one, so it is rejected at the boundary, not at use.
2. **EK serial and MAC are not equivalent.** The serial is a decimal string
   compared case-insensitively; the certificate is a key. A deployment that
   sets only `EKSerial` has string-matched identity, not cryptographic
   identity. That is a supported configuration and it is weaker — say so in
   your threat model rather than assuming the EK path is in force.
3. **IDevID is the runtime credential.** `Device.Hostname` is documented as
   *"the IDevID common name (FQDN) recorded at enrollment"*, and
   `GET /api/v1/device/profile` and `POST /api/v1/device/activate` extract the
   serial from the **verified client certificate** through the mTLS middleware.
   A caller that cannot present an IDevID cannot reach either route. IDevID
   issuance itself is a separate feature.
4. **Boot-time config lookup is cross-tenant by design.** `FindConfigForDevice`
   and the boot fetch (`GET /api/v1/platform/devices/config`) search every tenant.
   Tenant isolation for this one path is provided by the uniqueness of the
   EK serial / MAC, not by a tenant filter.
5. **The provisioning config-fetch routes are unauthenticated at the transport
   layer.** `pkg/webservice/v1/router/device.go` registers
   `/api/v1/provisioning/config`, `/config/nonce`, `/sign` and
   `/sessions/{id}/poll` with no transport guard, because a machine at boot has
   no client certificate — they are EAB- (and, for `/sign`, EK-) authenticated
   at the application layer instead. The operator routes on the same prefix are
   scoped: `GET /provisioning/sessions` and `/sessions/{id}` need
   `provisioning:read`, and `POST /sessions/{id}/fulfill` needs
   `provisioning:write`. Those routes belong to
   the config-delivery feature; they are named here because they sit on the
   same router and an operator reading firewall rules will see them adjacent to
   device routes. The device feature has two such routes of its own.
   `POST /api/v1/device/boot/certificate` takes no client certificate, because
   the node needs the answer to present one; it answers only a signature by
   the IDevID key over the connection (§4.5). `GET /api/v1/platform/devices/config` is
   not on that router at all: only the provisioning listener serves it (§4.2),
   and its only authentication is where that listener is reachable from.
6. **BMC credentials live inside the profile.** `DeviceProfile.BMC` carries
   `Username` and `Password`; the password field is tagged `secret:"true"` and
   the config-snapshot redactor (`pkg/config/snapshot.go`) hides keys
   containing `password`. Grant `device:read` only to principals trusted with
   the platform's management credentials.
7. **Violation severity drives enforcement.** `ViolationSeveritySevere` puts a
   port admin-down and the device in `suspended`; `ViolationSeverityWarning`
   moves it to the quarantine zone in `quarantined`. `ViolationEvent.Validate`
   rejects an unrecognised severity or source rather than defaulting to the
   lenient branch. An operator's Disable takes the severe branch and Enable
   only the quarantine one (§4.6); no path writes a lifecycle state the port
   does not already enforce, which is why the generic device update refuses
   `state`.

## 6. Failure posture

- Profile assignment **fails closed on identity**: `AssignToDeviceWithEK`
  returns `ErrDeviceIdentityRequired` when neither EK serial nor MAC is
  supplied. There is no "assign to whatever turns up".
- Config resolution **fails closed on a miss**: `FindConfigForDevice` returns
  `ErrNoMatchingConfig` rather than a default profile. A machine with no
  matching record gets nothing.
- Lifecycle transitions **fail closed on the table**: `CanTransitionTo` returns
  `ErrInvalidTransition` for any pair not in `allowedTransitions`, and
  `revoked` is terminal with no outgoing edges.
- Operator Disable and Enable **fail closed on enforcement**: with no SDN
  policy engine or no switch port they are refused, and a refused call leaves
  both the record and the port untouched. An Enable that fails after
  unblocking the port blocks it again.
- The activation switch move **fails the request**, not just the log: a
  non-nil error from `prepareSwitchTransition` produces a 500 before the SDN
  policy step runs, and a non-nil error from `commitSwitchTransition` (which
  runs only after enforcement) produces a 500 with the physical port
  fail-closed.

## 7. What this feature deliberately does not do

- **It does not program the network.** `pkg/device/sdn_integration.go` declares
  the `SDNIntegration` interface, `NetworkEvent`, `NetworkPhase` and
  `NetworkEventContext` — the *contract* by which device lifecycle events reach
  a network controller. The device package contains **no implementation** of
  that interface; `DeviceSDNAdapter` (`pkg/sdn/policy/adapter/`) implements it. Bridges, ports, flows, VLANs and 802.1X port authentication
  are [`docs/sdn/`](../sdn/); physical switch ports are
  [`docs/switch/`](../switch/). The operator lifecycle (§4.6) reaches the
  network only through the `PortEnforcer` interface the SDN policy package
  implements.
- **It does not verify attestation.** It stores `AttestPub`, `AttestCert`,
  `EKCert` and `EventLog` and it consumes a `ViolationEvent`. Deciding whether a quote is
  acceptable is [`docs/attestation/`](../attestation/).
- **It does not issue certificates.** The EK certificate is a vendor or CA
  artefact that is prestaged and compared. IDevID/LDevID issuance is a separate
  feature.
- **It does not deliver configuration to booting machines.** It resolves
  *which* config applies. The nonce, EAB authentication, EK binding and remote
  Secure Boot digest signing are `pkg/provisioning/configdelivery/`.
- **It does not power machines on.** BMC/Redfish/IPMI is
  [`docs/bmc/`](../bmc/); the profile only carries the connection settings.
- **It does not enforce tenancy on the boot-time lookup.** See §5.4.
- **It does not deduplicate profiles.** Two profiles may carry overlapping
  match rules; `FindMatchingProfile` returns the first hit in storage-iteration
  order and that order is not specified. Write disjoint rules.
- **It does not cache.** Every lookup goes to storage. There is no invalidation
  path because there is nothing to invalidate.

## 8. Related

- [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/sdn/`](../sdn/) — bridges, ports, flows, port authentication
- [`docs/switch/`](../switch/) — physical switch port operations
- [`docs/vtpm/`](../vtpm/) — vTPM bundles bound to a device profile
- [`docs/attestation/`](../attestation/) · [`docs/bmc/`](../bmc/)
