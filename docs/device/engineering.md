# Device Identity, Profiles and Inventory — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/device/`, `pkg/device/entities/`, `pkg/device/dao/`, `pkg/storage/quicbaas/device*.go` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

This is the contract an implementer works from: the exported surface, the
invariants, the errors and the storage behaviour of `pkg/device`.

---

## 1. Package layout

| File | Holds |
|---|---|
| `pkg/device/service.go` | `Service` — device CRUD |
| `pkg/device/profile_service.go` | `ProfileService` — profile CRUD, matching, assignment |
| `pkg/device/template_service.go` | `TemplateService` — template CRUD, template → profile |
| `pkg/device/types.go` | The three service interfaces |
| `pkg/device/datastore.go` | `Datastore` — DAO factory over `quicbaas.Storage` |
| `pkg/device/dao/types.go` | `DeviceDAO`, `DeviceProfileDAO`, `DeviceTemplateDAO` |
| `pkg/device/config.go` | `Config`, `DefaultConfig`, `Configuration`, `DatastorePartition` |
| `pkg/device/errors.go` | Typed errors, `MessageError`, `WrappedError` |
| `pkg/device/id.go` | `NewID()` |
| `pkg/device/registration.go` | `Registrar`, `Registration`, `Register` — the ONE find-or-create used by ACME enrollment and by the control plane; PEM helpers and `IsRecordNotFound` |
| `pkg/device/controlplane.go` | `ControlPlaneTPM`, `ControlPlaneRegistrar` — the control plane's own device record, read from its own TPM |
| `pkg/device/attestcert.go` | `AttestCertRecorder` — records, re-issues or clears a device's attestation certificate |
| `pkg/device/binding.go` | `DeviceBinding`, `BindingFromDevice` — the profile identity derived from a device record |
| `pkg/device/request.go`, `wire_id.go` | `Request`, `DecodeRequest`, `ID` — the REST device body and the string form of ids |
| `pkg/device/sdn_integration.go` | `SDNIntegration` interface and its event types — **contract only** |
| `pkg/device/lifecycle.go` | `LifecycleService` — operator Disable/Enable; `PortEnforcer`, `ReattestationRequester` |
| `pkg/device/entities/device.go` | `Device`, `DeviceState`, `allowedTransitions`, `ErrInvalidTransition` |
| `pkg/device/entities/profile.go` | `DeviceProfile`, `NetworkPhaseConfig`, `ProfileMatchRules`, `ACLConfig`, `DHCPPoolConfig`, `PlatformdConfigRef`, `DeviceRole`, `AuthMethod` |
| `pkg/device/entities/template.go` | `DeviceTemplate` |
| `pkg/device/entities/ekcert.go` | `ParseEKCertPEM`, `ValidateEKCertPEM`, `EKSerialFromCertPEM`, `ErrEKCertNotPEM`, `ErrEKCertInvalid` |
| `pkg/device/entities/ekidentity.go` | `EKNodeIdentity`, `IsEKNodeIdentity`, `ErrEKPublicKeyInvalid` |
| `pkg/device/entities/profile_dice.go`, `profile_device_class.go`, `pcr_baseline.go` | DICE identity, MCU device class and PCR baseline fields of a profile |
| `pkg/device/entities/config_yaml.go` | `MarshalConfigYAML` |
| `pkg/device/entities/errors.go` | Entity errors |
| `pkg/device/entities/bmc.go` | `BMCConfig`, `BMCProtocol`, its validation errors |
| `pkg/device/entities/bmc_enrollment.go` | `BMCEnrollment` |
| `pkg/device/entities/violation.go` | `ViolationEvent`, `ViolationSeverity`, `ViolationSource` |
| `pkg/storage/quicbaas/device.go`, `device_profile.go`, `device_template.go` | The three DAO implementations |

## 2. Exported surface

### 2.1 Interfaces (`pkg/device/types.go`)

```go
type DeviceService interface {
    Create(ctx, *entities.Device) error // assigns the ID when none is given
    Save(ctx, *entities.Device) error
    Get(ctx, id uint64) (*entities.Device, error)
    Delete(ctx, *entities.Device) error
    Update(ctx, *entities.Device) error
    Count(ctx) (int, error)
    Page(ctx, datastore.PageQuery) (datastore.PageResult[*entities.Device], error)
    FindBySerial(ctx, serial string) (*entities.Device, error)
    FindByHostname(ctx, hostname string) (*entities.Device, error)
}
```

`DeviceProfileService` adds `FindByMACAddress`, `FindBySerial`,
`FindMatchingProfile`, `FindProfileForDevice` (EK binding first, else match
rules, else `ErrNoProfileForDevice`), `AssignToDeviceWithEK`,
`UnassignFromDevice`. Its `Update` also takes `...ProfileUpdateOption`:
`ClearTLSServerName`, `ClearEKCert` and `ClearEKFirstUse`.

`DeviceTemplateService` adds `FindByName(ctx, tenantID, name)`, `ToProfile`,
`ToProfileWithConfigOverrides`.

**`FindConfigForDevice`, `FindBoundProfile`, `AssignToDevice`, `PinFirstUseEK`
and `DAO` are on the concrete `*ProfileService` only** — they are not members of the `DeviceProfileService`
interface, as `ResolveIDevID`, which finds a device by its recorded IDevID
certificate, is on `*Service` only. `FindConfigForDevice` has its own one-method interface,
`ConfigForDeviceFinder`: the REST handler and the daemon's `DeviceGRPCService`
assert the profile service they were given against it, so gRPC, Unix and the
embedded transport resolve configs through the same method REST does.

**`CreateProfileFromTemplate(ctx, templates, profiles, templateID, overrides)`**
is a package function, not a method, because it spans both services: it calls
`ToProfile`, assigns an ID when the overrides carry none, and saves the profile.
The REST route and `DeviceGRPCService.CreateProfileFromTemplate` both call it.
A nil service is `ErrTemplateProfileDependency{Name}`.

### 2.2 Constructors

| Constructor | Signature |
|---|---|
| `NewDatastore` | `(quicbaas.Storage, *logging.Logger) *Datastore` |
| `NewService` | `(*Datastore) (*Service, error)` |
| `NewProfileService` | `(*Datastore) (*ProfileService, error)` |
| `NewTemplateService` | `(*Datastore) (*TemplateService, error)` |
| `NewLifecycleService` | `(DeviceService, PortEnforcer, ...LifecycleOption) (*LifecycleService, error)` |
| `NewAttestCertRecorder` | `(DeviceService, AttestationCertificateAuthority, ...AttestCertRecorderOption) (*AttestCertRecorder, error)` |
| `NewControlPlaneRegistrar` | `(ControlPlaneRegistrarConfig) (*ControlPlaneRegistrar, error)` |

The three storage services take exactly one argument. The options of
`NewAttestCertRecorder` are `WithAttestCertAuditor`, `WithAttestCertLogger`
and `WithAttestCertClock`; those of `NewLifecycleService` are
`WithLifecycleReattestation(ReattestationRequester)` and
`WithLifecycleLogger(*slog.Logger)`. A nil `DeviceService` or `PortEnforcer`
is `ErrLifecycleDependency`.

`LifecycleService` holds two seams, both implemented outside the package:

```go
type PortEnforcer interface { // policy.QuarantineManager
    OperatorSuspend(ctx, deviceID uint64, portID, reason string) (*entities.Device, error)
    OperatorReadmit(ctx, deviceID uint64, portID string) (*entities.Device, error)
}
type ReattestationRequester interface { // reporting.Collector
    Refresh(deviceID string) error
}
```

`Disable(ctx, id, reason)` and `Enable(ctx, id)` return a `LifecycleResult`
carrying the saved `Device`, the `PreviousState` and, for Enable,
`ReattestationRequested`.

`Datastore` exposes `DeviceDAO()`, `ProfileDAO()`, `TemplateDAO()`. All three
return `(dao.X, error)` and, in the current implementation, never return a
non-nil error — they construct the quicbaas DAO directly.

`ProfileService.DAO()` returns the underlying `dao.DeviceProfileDAO`; its doc
comment says it exists for *"the SDN enrollment hook constructor which requires
direct DAO access for profile matching during device enrollment."* Do not reach
for it otherwise.

### 2.3 Compile-time interface checks

Only one exists: `var _ DeviceTemplateService = (*TemplateService)(nil)` in
`template_service.go`. `*Service` and `*ProfileService` carry no equivalent
assertion.

## 3. Invariants

1. **A zero ID is always rejected.** `Save`, `Get`, `Delete`, `Update` on all
   three services reject `ID == 0` before touching storage
   (`ErrInvalidDeviceID`, `ErrInvalidProfileID{}`, `ErrInvalidTemplateID{}`).
   `NewID()` guards against minting `0` for exactly this reason.

   **`DeviceService.Create` is the create verb, and it assigns the ID.** A
   caller creating a device has no ID to supply — that is what creation
   means — so `Save` is the wrong validator for it. `Create` mints through
   `NewID()` when the incoming ID is zero, then takes the ordinary `Save`
   path. It defaults `State` to `registered` and both timestamps. A
   serial another device holds is refused (`ErrDeviceSerialExists`);
   `createLock` is held across the check and the save. `Create` does not check
   an empty serial: `DecodeCreateRequest` and the gRPC handler refuse one
   (`ErrDeviceSerialRequired`). A caller-supplied non-zero ID is honoured, and `Create` does not
   check whether that ID is in use.

   Every transport's create verb goes through it: `CreateDevice` on the
   daemon gRPC service (which gRPC, Unix and QUIC `OpDeviceRegister` all
   reach), both MCP service providers' `DeviceRegister`, and the REST
   `POST /api/v1/platform/devices` handler. Enrollment uses `Register`, which assigns
   the ID before it saves.

   `Create` and `Save` answer `ErrNilDevice` for a nil device rather than
   dereferencing it; `Update` and `Delete` answer `ErrInvalidDeviceID`.
2. **Enrollment has one registration implementation.** `device.Register` is
   find-or-create by product serial, and both callers reach it: the ACME
   order-finalize hook in `pkg/webservice/v1/registry.go` maps
   `TCGEnrollmentData` onto a `Registration`, and `ControlPlaneRegistrar` maps
   the control plane's own TPM onto the same structure. Three rules live
   inside it and nowhere else. The **serial lookup is verified**: qrdb's
   secondary-index path can return a record whose serial does not match the
   query when the index is incomplete, so a mismatched hit becomes a create
   rather than an overwrite of an unrelated device. And **an empty field is
   never written**: a re-enrollment that omits the event log, the EK
   certificate or a public area must not erase the one already recorded
   (`Model` and `State = registered` are always written). And **an EK-derived
   serial or hostname must be the identity of the enrollment's own EK
   certificate**, or registration is refused
   (`ErrRegistrationEKIdentityUnbound`).
   A `FindBySerial` failure that is not a not-found falls through to create —
   abandoning a device the CA has just issued certificates to would leave an
   identity nothing in the fleet can join against.
3. **An attestation certificate is recorded only when it carries
   tcg-cap-verifiedTPMRestricted.** `device.Register` gates `AttestCertPEM`
   on `vm.CarriesVerifiedTPMRestricted` — the same predicate the device quote
   verifier and `platformctl tpm status` use, so the three cannot disagree —
   and drops one that does not parse for the same reason. A dropped
   certificate leaves any already-recorded one untouched and comes back as
   `RegistrationResult.AttestCertWarning` for the caller to log.

   This is not a nicety. The quote verifier treats the two cases differently:
   **no** attestation certificate is an *absent* check, so the device is
   denied service and nothing is quarantined; a certificate that is
   **present** and fails verification is a *failed* check, which is a
   **cryptographic** failure, and `attestation/service.RecordDeviceVerdict`
   dispatches a cryptographic verdict to the quarantine observers. Recording
   a certificate the platform cannot verify therefore converts "cannot be
   attested" into "attestation failed", and the machine takes itself off the
   network on its next collection. On a control plane registering itself the
   machine in question is the control plane.

   The gate is deliberately narrower than `device attest-cert record`,
   which additionally chains the certificate to the platform CA and checks it
   certifies the enrolled attestation key. Those two hold by construction at
   enrollment — the CA issued the certificate moments ago over the key in the
   same enrollment — while the policy attribute does not. Registration stays a
   registry write: it emits no verdict and notifies no observer. The repair
   for a device whose certificate was dropped is
   `platformctl device attest-cert record <id> --reissue` once the CA stamps
   the policy.
4. **`Update` reads before it writes.** All three `Update` methods `Get` the
   record first and return a wrapped error if it is absent, so `Update` cannot
   create. `Save` can.

   **`DeviceService.Update` merges rather than replaces.** A zero-valued
   incoming field inherits the stored value, because the REST contract carries
   only what a caller edits. Two groups are protected:

   | group | fields |
   |---|---|
   | lifecycle / liveness | `State`, `StateReason`, `Hostname`, `NetworkPortID`, `SwitchName`, `SwitchPort`, `LastHeartbeatAt`, `LastHeartbeatAddr`, `LastAttestedAt`, `ActivatedAt`, `CreatedAt`, `PriorState`, `PriorZone`, `PriorPortClass`, `BMCEnrollment` |
   | identity / enrollment | `TenantID`, `EKCert`, `ProfileID`, `AttestPub`, `AttestCert`, `IDevIDCert`, `SigningPub`, `EventLog`, `HashAlgoId`, `Model`, `Serial` |

   `EKCert` and `AttestPub` are what let an attested machine prove it is the
   same machine, so an update that does not name them must keep them.
   `device.Request` has **no tenant field**, so a REST update can never
   change `TenantID`.

   Merging does not freeze a field — a caller sending a new value still wins,
   which is what keeps `Model` and `Serial` editable. A new serial that another
   device holds is `ErrDeviceSerialExists`. Clearing one of these is
   deliberately not expressible through `Update`; `Save` is the unrestricted
   server-owned write path, and `ClearAttestCert` is the one method that
   empties the attestation certificate.

   **`ProfileService.Update` replaces the profile but keeps what the request
   omits** for `PCRBaseline`, `TLSServerName` (unless `ClearTLSServerName` is
   passed; passing it with a name is `ErrTLSServerNameClearConflict`),
   `DICEDeviceID`, `DeviceClass`, `GoldenFWHash`, `Assigned`/`AssignedAt`,
   `TenantID`, `BMC`, `WorkloadPCR` and the device binding (`EKSerial`,
   `MACAddress`, `EKCert`, `EKFirstUse`; `ClearEKCert` and `ClearEKFirstUse`
   ask for the empty value). A handler that merges a request onto a record it
   read passes the binding fields only as the request supplied them: the
   service fills the others from the record stored at the save. One mutex per
   `ProfileService` holds each read and its save together; the store has no
   conditional write for a profile, so two control-plane nodes that save one
   profile at the same moment are not ordered. **`TemplateService.Update` replaces the
   whole template** and keeps only `CreatedAt`.
5. **IDs fit in 2^53.** `NewID()` = 21-bit seconds-since-2024 prefix `<<32` |
   32-bit process counter. Monotonic within a process; the time prefix advances
   across restarts. Every internal allocator of a device id must funnel through
   it so the wire format stays consistent.

   Two callers mint a device id: `Service.Create` and `Register`. Transport
   adapters do not mint device ids. Profile and template ids are minted with
   the same `NewID()` by `CreateProfileFromTemplate` and by the transports'
   create handlers.
6. **Template timestamps are service-managed.** `TemplateService.Save` sets
   `CreatedAt` if zero and always sets `UpdatedAt`; `Update` sets `UpdatedAt`.
   The profile service does **not** manage timestamps. The device `Service`
   does: `Create` defaults `UpdatedAt` to `CreatedAt`, and `Update`,
   `ClearAttestCert` and `RecordHeartbeat` stamp `UpdatedAt`; `Transition()`
   also stamps it.
7. **`ToProfile` does not persist.** Its doc comment is explicit: *"It does NOT
   save the profile -- the caller is responsible for saving."* The returned
   profile has no ID unless an override supplied one.
8. **Template config is deep-copied, match rules are deep-copied by YAML
   round-trip** (`deepCopyMatchRules`). Overrides passed to `ToProfile` are
   assigned by reference for `PlatformdConfig` and `MatchRules`, and merged
   key-by-key for `Networks`.
9. **The merged config lands in two places.**
   `ToProfileWithConfigOverrides` writes the merged map to **both**
   `profile.Config` and `profile.PlatformdConfig.Inline`. The duplication is
   intentional and documented in the source — `Config` is what config delivery
   returns, `PlatformdConfig.Inline` is back-compatibility.
10. **Assignment is idempotent in shape, not in time.**
   `AssignToDeviceWithEK` overwrites `EKSerial`, `MACAddress` and `EKCert` only
   when the corresponding argument is non-empty, then unconditionally sets
   `Assigned = true` and `AssignedAt = time.Now().UTC()`. Re-running it moves
   the timestamp. An assignment without a certificate clears a stored `EKCert`
   that belongs to another device: one whose own serial is not the given EK
   serial or, when only a MAC address is given, one on a profile that did not
   record exactly that address before. Both addresses must be complete: a part
   of one never counts as equal. A profile with no recorded address loses
   the certificate even when its MAC rule fits: a rule may fit several devices.
   `Update` applies the same rule (`certStays`) to an edit that changes the
   serial or the address: only a value that differs from the stored one names a
   device, so an edit of the address alone does not lean on the stored serial.
   An edit that changes neither keeps the certificate, and one that brings
   another certificate stores that one.
11. **Unassignment is total.** `UnassignFromDevice` clears `EKSerial`,
   `MACAddress`, `EKCert`, `DICEDeviceID`, `Assigned` and `AssignedAt`: every
   field that binds the profile to one device. `GoldenFWHash` and
   `DeviceClass` describe the firmware and the board, so they stay.
   `EKFirstUse` stays only on a profile that held no EK certificate: storing
   one spends the first use, and no way to clear it arms the profile again.
12. **Lifecycle transitions are table-driven.** `DeviceState.CanTransitionTo`
    consults `allowedTransitions`; `Device.Transition` applies it and stamps
    `UpdatedAt`. `revoked` has an empty target set and is terminal.
    `suspended → quarantined` exists for the operator Enable.

    **An operator lifecycle change is enforced first or not at all.**
    `LifecycleService` is the only operator path that changes a device's
    state; the generic update never carries one. It refuses a device with no
    `NetworkPortID` (`ErrDeviceNotOnFabric`) before calling the enforcer, and
    the enforcer checks the transition before it touches the port. Disable
    records `suspended` with `StateReason` = `"operator: " + reason`
    (`"operator: disabled"` when blank; a reason over
    `MaxLifecycleReasonLength` = 256 bytes is `ErrLifecycleReasonTooLong`).
    Enable records `quarantined`, never `attested`: only a passing
    re-attestation restores the prior state, and the prior record written at
    suspension survives the re-enable for that purpose. A failed re-attestation
    request is logged, not returned.
13. **Roles resolve in one place.** `entities.ParseDeviceRole` is the only
    string-to-`DeviceRole` mapping (a map of canonical values plus aliases,
    case-insensitive). The bootstrap roles `control-plane`, `gateway` and
    `worker` are canonical members. Empty resolves to `DeviceRoleUnknown`;
    anything else outside the vocabulary is `ErrUnknownDeviceRole` — no caller
    may fall back to `unknown` for an unrecognised string. `IsValid` is true
    only for canonical spellings, so an alias never reaches storage.
14. **Seeded templates are role-keyed.** `device.NewRoleTemplate(role, config)`
    is the single constructor for the bootstrap seeder's upload, served only
    by the seeder router (see [api.md](api.md) §4.1): `Name` = `Role` =
    the canonical role string, `Config` verbatim, `ID` = `util.NewID([]byte(name))` of that same string.
15. **Only device writes are serialised.** The device `Service` takes a
    per-id striped mutex (`writeLock(id)`, `writeLockStripes` stripes) around
    `Save`, `Delete`, `Update`, `ClearAttestCert` and `RecordHeartbeat`, so
    writes to one device run one at a time within a process. `createLock`
    also serialises `Create` and any `Update` that carries a serial, so two
    writers cannot take one serial. `ProfileService`
    and `TemplateService` hold no lock: their read-modify-write sequences
    (`Update`, `AssignToDeviceWithEK`, `UnassignFromDevice`) are **not
    atomic** — two concurrent assignments to the same profile race.
    Pagination has no snapshot isolation.

## 4. Error semantics

### 4.1 Package errors (`pkg/device/errors.go`, `profile_service.go`, `service.go`)

The service errors are listed here; the attestation-certificate
(`ErrAttestCert…`), registration (`ErrRegistration…`) and control-plane
(`ErrControlPlane…`) errors are documented on their types in `errors.go`.

| Error | Type | Returned when |
|---|---|---|
| `ErrInvalidDeviceID` | `*MessageError` value | Device id or `device.ID` is zero; `Update` or `Delete` given a nil device |
| `ErrNilDevice` | `*MessageError` value | `Create` or `Save` given a nil device |
| `ErrIdentityRequired` | `*MessageError` value | `ResolveIdentity` / `RecordHeartbeat` with an empty identity, `ResolveIDevID` with no certificate |
| `ErrDeviceSerialRequired{}` | struct | `DecodeCreateRequest` (REST) or gRPC `CreateDevice` with no serial; not from `Service.Create` |
| `ErrDeviceSerialExists{…}` | struct | Create or `Update` with a serial another device holds |
| `ErrDeviceRequired{}` | struct | `FindProfileForDevice` or `FindBoundProfile` given a nil device |
| `ErrNoProfileForDevice{DeviceID, Serial, EKSerial}` | struct | `FindProfileForDevice`: no EK-bound profile and no matching rule; `FindBoundProfile`: no profile holds the device's EK key, or the one its enrollment recorded no longer does. Several holders without a recorded one are an unexported error that names their IDs |
| `ErrDeviceHasNoEKCert{…}` | struct | `BindingFromDevice` on a device record with no EK certificate and no serial or MAC supplied |
| `ErrInvalidProfileID{}` | struct | Profile id is zero, or `Update` given a nil profile |
| `ErrTLSServerNameClearConflict{}` | struct | Profile `Update` given both a TLS server name and `ClearTLSServerName` |
| `ErrRetiredNetworkKey{Field}` | struct | A profile that uses the name `trusted` for a network, a phase selector or a zone; the post-enrollment network is `admitted` |
| `ErrEKCertPEMRequired{}`, `ErrEKFirstUseSpent{…}`, `ErrEKFirstUseUnguarded{…}` | struct | `PinFirstUseEK` with no certificate, on a profile whose first use is taken, or on a store with no guarded create |
| `ErrInvalidTemplateID{}` | struct | Template id is zero |
| `ErrNilTemplate{}` | struct | A nil `*DeviceTemplate` was passed |
| `ErrTemplateNameRequired{}` | struct | `FindByName` or `Save` with an empty name |
| `ErrTemplateNotFound{ID}` | struct | Declared; **not returned by `pkg/device` today** — `TemplateService.Get` wraps the DAO error instead |
| `ErrDuplicateTemplateName{Name}` | struct | Declared; **not returned by `pkg/device` today** |
| `ErrTemplateConfigRequired{}` | struct | Declared; **not returned by `pkg/device` today** |
| `ErrTemplateProfileDependency{Name}` | struct | `CreateProfileFromTemplate` given a nil template or profile service |
| `ErrProfileNotAssigned{ID}` | struct | Declared; **not returned by `pkg/device` today** |
| `ErrDeviceIdentityRequired{}` | struct | `FindConfigForDevice` / `AssignToDeviceWithEK` with neither EK serial nor MAC |
| `ErrNoMatchingConfig{EKSerial, MAC}` | struct | `FindConfigForDevice` found nothing |
| `ErrProfileVLANsNotDistinct{VLAN}` | struct | A profile's provisioning and admitted networks share a VLAN, on any path that can introduce it — `Save`, `Update`, `AssignToDeviceWithEK`. Never from `UnassignFromDevice` or `Delete` (see below) |
| `ErrLifecycleUnenforced{}` | struct | Operator Disable/Enable on a daemon with no `LifecycleService` (no SDN policy engine); returned by the transports, not by `LifecycleService` |
| `ErrDeviceNotOnFabric{DeviceID}` | struct | Disable/Enable on a device with no `NetworkPortID` |
| `ErrLifecycleReasonTooLong{Max}` | struct | Disable reason over `MaxLifecycleReasonLength` bytes after trimming |
| `ErrLifecycleDependency{Name}` | struct | `NewLifecycleService` given a nil dependency |

**`ProfileService.save` is the one call to `profileDAO.Save`**, and
**`saveValidated` is the seam every path that can INTRODUCE invalid network
state goes through** (it also validates the DICE fields and the device class,
clears `EKFirstUse` on a profile with an EK certificate, and releases the
first-use claim of a profile saved armed for first use) — `Save`, `Update`, and `AssignToDeviceWithEK` (with its
`AssignToDevice` wrapper). To reach the DAO you go through `save`; to
introduce state you go through `saveValidated` first. That is what makes the
enforcement claim checkable rather than aspirational; do not add a second
`profileDAO.Save`.

The assignment path matters precisely because it does *not* touch the network
config: it loads a profile, sets its EK serial / MAC / assignment state, and
writes it back. Binding a profile with invalid networks to real hardware is
the direction that must be refused.

**`UnassignFromDevice` deliberately does not validate**, and calls `save`
directly. Validation guards the *introduction* of invalid state; unassign is
the *removal* path. Refusing to unassign a profile whose VLANs are already
invalid strands the operator — the device cannot be detached from a profile
it is trying to stop using until someone repairs a profile nobody wants any
more, which is the wrong constraint during an incident. `Delete` does not
validate either, so refusing here would protect an inconsistency in which
paths validate rather than an invariant. The failure mode this permits (an
invalid profile briefly stays stored) is strictly less bad than the one it
avoids, and activation is independently protected by the runtime guard in
`prepareSwitchTransition` (`pkg/webservice/v1/device/handler.go`). Do not restore "consistency" by routing unassign
through `saveValidated`; `TestProfileService_UnassignDoesNotValidate` exists
to catch that.

Four of the errors above are declared but returned nowhere in `pkg/device`;
the table marks each.

`MessageError` (message, no cause) and `WrappedError` (message + `Unwrap`) are
the two generic shapes. **Every service method that fails from storage returns
`&WrappedError{Msg: …, Err: err}`**, so `errors.Is`/`errors.As` reach the
underlying DAO error — including `quicbaas.ErrNotFoundByIndex`.

### 4.2 Entity errors

| Error | Package | Meaning |
|---|---|---|
| `ErrInvalidTransition{From, To}` | `entities` | Lifecycle transition not in the table |
| `ErrUnknownDeviceRole{Role}` | `entities` | `ParseDeviceRole` given a non-empty string outside the role vocabulary; REST surfaces it as `400` |
| `ErrEKCertNotPEM{}` | `entities` | `pem.Decode` produced no block |
| `ErrEKCertInvalid{Cause}` | `entities` | PEM decoded but `x509.ParseCertificate` failed; `Unwrap` exposes the parse error |
| `ErrInvalidViolationSeverity{Value}` | `entities` | Severity outside `warning` / `severe` |
| `ErrInvalidViolationSource{Value}` | `entities` | Source outside `attestation` |
| `ErrBMCAddressRequired{}`, `ErrBMCUsernameRequired{}`, `ErrBMCPasswordRequired{}`, `ErrBMCInvalidPort{Port}`, `ErrBMCUnknownProtocol{Protocol}` | `entities` | `BMCConfig.Validate` |

### 4.3 Fail-closed paths

| Path | Behaviour |
|---|---|
| `ValidateEKCertPEM` | Empty string is valid (no prestage). A **non-empty unparseable** value is rejected at every transport boundary — gRPC, REST, QUIC, MCP and CLI all call it. It is never stored unvalidated. |
| `FindConfigForDevice` | No fallback profile, no default. A miss is `ErrNoMatchingConfig`. |
| `AssignToDeviceWithEK` | No identity ⇒ `ErrDeviceIdentityRequired`, before any storage read. |
| `DeviceState.CanTransitionTo` | Unknown source state ⇒ `ErrInvalidTransition`, not "allow". |
| `ViolationEvent.Validate` | Unrecognised severity or source ⇒ error, never the lenient branch. |
| `LifecycleService.Disable` / `Enable` | No engine ⇒ `ErrLifecycleUnenforced`; no port ⇒ `ErrDeviceNotOnFabric`; a disallowed transition, a device that is not suspended, or no quarantine-role zone ⇒ refused before the port is touched. An Enable failure after `UnblockPort` re-blocks the port. |
| `Handler.Activate` | A switch-move validation error ⇒ HTTP 500 before the SDN policy step; a physical-commit error after enforcement ⇒ HTTP 500 with the port fail-closed on the provisioning VLAN. |
| `Handler.GetProfile` / `Handler.Activate` | Missing serial in the mTLS-populated context ⇒ 400 `ErrMissingSerial`. The serial is never taken from the request body. `Activate` with a certificate that names no tenant ⇒ 403. |
| Device IDevID client (`App.newIDevIDClient`: activation and heartbeat) | Refused at construction, never at the handshake: no TPM, IDevID config or platform key store ⇒ `provisioning.ErrMissingCertificate`; no public key ⇒ `app.ErrIDevIDPublicKeyMissing`; unparseable public-key bytes in the key attributes ⇒ `platform.ErrTPMSignerPublicKey`. |
| Diskless boot (`BootCertificate` / `BootDelivery`) over Unix or MCP | Not a valid channel for boot proofs: a Unix socket has no TLS, and an MCP tool call passes no TLS channel to the boot service, so there is no exporter to bind the proof to. The SDK refuses with `*transport.ErrChannelBindingUnavailable` before sending; the daemon answers `ErrBootChannelRequired` without calling the boot service. No weaker binding is substituted ([architecture.md §4.5](architecture.md#45-diskless-boot-a-proof-is-made-on-the-connection-that-carries-it), [api.md §4.6](api.md#46-diskless-boot-delivery)). |

**One path is deliberately open:** `prepareSwitchTransition` returns a nil
move when no switch service is configured or when the context carries no
switch name/port. platformd sets neither context value, so its activation
moves no physical port: "activation succeeded" does not imply "the port
moved".

## 5. Configuration

`pkg/device/config.go`:

```go
type Config struct {
    QuicBaaS  *quicbaas.Config `yaml:"quicbaas"  json:"quicbaas"  mapstructure:"quicbaas"`
    ShardID   uint64           `yaml:"shard-id"  json:"shard_id"  mapstructure:"shard-id"`
    Partition string           `yaml:"partition" json:"partition" mapstructure:"partition"`
}
```

| Key | Type | Default (`DefaultConfig`) |
|---|---|---|
| `quicbaas.storage-backend` | string | `pebble` |
| `quicbaas.data-dir` | string | `trusted-data/quicbaas` |
| `quicbaas.wal-dir` | string | `trusted-data/quicbaas/wal` |
| `quicbaas.node-id` | uint64 | `1` |
| `quicbaas.spiffe-trust-domain` | string | `example.internal` |
| `quicbaas.cache-size` | int | `64 * 1024 * 1024` |
| `quicbaas.log-level` | string | `warn` |
| `quicbaas.consistency-level` | — | `quicbaas.ConsistencyLinearizable` |
| `shard-id` | uint64 | `0` |
| `partition` | string | `devices` |

No production code reads `Config` or `DefaultConfig`: platformd builds the
`Datastore` from the storage it already holds, configured by the platform's
own storage settings, so these keys are not settings of an installed control
plane.

Two package-level variables also exist: `DatastorePartition = "devices"` and
`Configuration *Config` (nil). Neither is read by production code.

**There are no device-specific environment variables.** The `PLATFORMCTL_*`
variables in [cli.md](cli.md) are client-side.

Profile-level configuration knobs worth knowing:

| Field | Default when unset | Notes |
|---|---|---|
| `DeviceProfile.EnrollmentNetwork` | `DefaultEnrollmentNetwork` = `"provisioning"` | Resolved by `GetEnrollmentNetworkConfig()` |
| `DeviceProfile.PostEnrollmentNetwork` | `DefaultPostEnrollmentNetwork` = `"admitted"` | `GetPostEnrollmentNetworkConfig()` also back-fills `Zone` from the profile-level `Zone` and returns a **copy**, so the stored map entry is not mutated |
| `DeviceProfile.FailureNetwork` | `DefaultFailureNetwork` = `"quarantine"` | `GetFailureNetworkConfig()` |
| `DeviceProfile.WorkloadPCR` | `DefaultWorkloadPCR` = `14` | `GetWorkloadPCR()`; valid 0–23, and 0 means "use the default" |
| `BMCConfig.Port` | `DefaultBMCIPMIPort` = `623` / `DefaultBMCRedfishPort` = `443` | `EffectivePort()` picks by protocol |

## 6. Persistence

- Backend: `quicbaas.Storage`, exclusively. `Datastore` has no backend switch.
- The raw-key device, profile and template DAOs save, get by ID and delete at
  `quicbaas.consistency-level`; their list and query requests name no level.
- Entity types are addressed by the quicbaas DAO layer; profiles use the entity
  type constant `entityTypeDeviceProfile` in `pkg/storage/quicbaas/`.
- **Every `Find*` on `DeviceProfileDAO` is a full scan.** The implementation
  pages `storage.List(ctx, entityTypeDeviceProfile, 1000, pageToken, shardID)`
  and filters in Go. There is no secondary index. Cost is O(profiles) per
  lookup, per request.
- Normalisation on the scan paths:
  - `FindByMACPrefix` lowercases both the input and the stored `MACPrefix`.
  - `FindBySerialPrefix` uppercases both the input and the stored
    `SerialPrefix`.
  - `FindMatchingProfile` lowercases the MAC and uppercases the serial, and
    compares them against a copy of the stored rules normalised the same way
    (MAC prefix lowercase, serial prefixes uppercase) before calling
    `ProfileMatchRules.Matches`, so a prefix stored as `AA:BB:ce` matches
    `aa:bb:CE:…`.
  - `FindByEKSerial` and `FindByExactMAC` use `strings.EqualFold`.
  - **`ProfileMatchRules.Matches` itself does no normalisation** — it is a plain
    prefix/equality comparison. Callers that invoke it directly (not through the
    DAO) get case-sensitive behaviour. That asymmetry is real; do not rely on
    `Matches` being case-insensitive.
- `ProfileMatchRules.Matches` is **OR across fields**: any single non-empty
  rule that matches returns true. `Model` and the legacy `ModelPattern` are
  exact equality; `MACPrefix`, `SerialPrefix` and legacy `SerialPattern` are
  prefixes. `ManufacturerMatch`, `TPMVendor` and `CustomAttributes` participate
  in `IsEmpty()` but are **not evaluated** by `Matches`.
- Every DAO in `pkg/storage/quicbaas/`
  decodes through one helper, `datastore.DecodeEntity`
  (`pkg/store/datastore/decode.go`), a `json.Decoder` with `UseNumber` that,
  like `json.Unmarshal`, refuses data after the document
  (`datastore.ErrTrailingData`). A number in an `any`-typed field, such as
  `DeviceProfile.Config` or `Blob.Entity`, therefore
  reads back as `json.Number`, not `float64`, and an integer above 2^53
  round-trips exactly (#125). The indexed qrdb profile DAO's index reads
  (`QRDBDeviceProfileDAO.GetByModel`, `ListByTenant`) re-read each hit by ID
  through the same helper, because the SDK's decoder reads such numbers as
  `float64`; a profile whose model or tenant changed since the index query is
  left out. Consumers that re-encode a config as YAML use
  `entities.MarshalConfigYAML`, which emits each `json.Number` as a plain YAML
  int or float with its digits unchanged; `yaml.Marshal` alone would quote it.
  JSON re-encodes need nothing: `json.Number` marshals as the number. The
  `codec_*` build tags select the SDK wire codec, which carries the stored
  bytes opaquely, so they do not change this decode.
- A profile whose stored JSON fails to unmarshal is **skipped with a warning**,
  not fatal (`logger.Warn("Failed to deserialize device profile", …)`), so one
  corrupt record does not hide a profile that matches. A scan that then matches
  nothing returns the decode failure (`ErrDeserializationFailed`) instead of a
  miss, because the unreadable record may be the one asked for.
- Migration/compatibility: `NetworkPhaseConfig`, `ProfileMatchRules` and
  `PlatformdConfigRef` each carry an explicit *"Legacy fields retained for
  YAML/JSON unmarshalling of existing configs"* block (`Subnet`, `DNSServers`,
  `DHCP`; `ModelPattern`, `SerialPattern`, `ManufacturerMatch`, `TPMVendor`,
  `CustomAttributes`; `ConfigName`, `ConfigPath`, `Version`). Do not remove
  them without a stored-record migration.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit — services | `pkg/device/service_test.go`, `profile_service_test.go`, `profile_service_config_test.go`, `template_service_test.go` | CRUD, validation, assignment, template → profile |
| Unit — entities | `pkg/device/entities/*_test.go` | State machine, EK-cert parsing, BMC validation, violations, match rules |
| Unit — DAO | `pkg/device/datastore_test.go` | DAO factory wiring |
| Unit — config | `pkg/device/config_test.go` | Defaults |
| Unit — SDN contract | `pkg/device/sdn_integration_test.go` | Event/phase validation |
| Benchmark | `pkg/device/benchmark_test.go` | Profile matching cost |
| Transport | `pkg/webservice/v1/device/*_test.go`, `pkg/webservice/v1/rest/device/*_test.go`, `pkg/api/daemon/quic_device_*_test.go`, `pkg/api/mcp/device_profile_dispatch_test.go` | REST routing, QUIC wire compatibility, MCP dispatch |
| Unit — operator lifecycle | `pkg/device/lifecycle_test.go`, `pkg/sdn/policy/quarantine_operator_test.go`, `pkg/api/daemon/device_grpc_lifecycle_test.go`, `pkg/webservice/v1/device/lifecycle_handler_test.go`, `pkg/api/mcp/tools_device_lifecycle_test.go`, `pkg/cli/commands/device/lifecycle_test.go`, `pkg/daemon/commands/device_lifecycle_init_test.go`, `pkg/api/grpc/method_permissions_test.go` | Port blocked before the record changes, refusals leave the port untouched, re-block on a failed Enable, gRPC/REST/QUIC/MCP status mapping, unenforced daemon refuses, every DeviceService RPC scoped |
| Unit — device mTLS identity | `pkg/app/idevid_mtls_test.go`, `pkg/app/idevid_activation_test.go`, `pkg/platform/keychain_test.go` | On the go-tpm-tools simulator (needs CGO and OpenSSL headers): the IDevID signs a TLS 1.3 `CertificateVerify` (`TestTPMSigner_IDevIDSignsTLS13ClientCertificateVerify`); activation over mTLS through the real router, middleware, handler, enrollment hook and policy engine authorizes the port, and a foreign-issued certificate changes nothing (`TestDeviceActivation_IDevIDOverMTLS`); PSS options reach the TPM; construction-time signer errors |
| Integration | `test/integration/device/multiprotocol_test.go` `OperatorLifecycle` | Every adapter (CLI, REST, gRPC, QUIC, MCP, Unix) refuses a device with no switch port and leaves its state unchanged. The enforced path needs an OVS port bound to a device and is covered by the unit tests above |

Fault-injection seam: the DAO interfaces in `pkg/device/dao/types.go` (swap a
fake `DeviceProfileDAO`).

## 8. Observability

- **Logging.** The DAO layer logs deserialisation failures at Warn with the
  entity id. `Handler.Activate` logs at Error for an SDN precheck or
  activation failure, a zone mismatch and a refused or failed switch VLAN
  transition, and at Info on success (`"Device %s activation complete: status=%s vlan=%d zone=%s port=%s"`).
  `commitSwitchTransition` logs `"Switch port %s/%s moved from VLAN %d to
  admitted VLAN %d for device %s"` at Info. `LifecycleService` logs every
  operator Disable (`"device disabled by operator"`, with the previous state
  and reason) and Enable (`"device re-enabled by operator into quarantine"`)
  at Info, and a failed re-attestation request at Warn. A refused transition
  is logged by the REST handler at Error.
- **Metrics.** `pkg/device` declares none.
- **Audit.** `pkg/device` writes no audit records itself.
- **Redaction.** `pkg/config/snapshot.go` redacts any config key whose name
  contains `password`, `secret`, `token`, `private` and similar substrings,
  substituting `••••`. `BMCConfig.Password` is additionally tagged
  `secret:"true"`. Note that `pkg/bootstrap.SecretStructTag` (the constant
  naming that tag) has one consumer, `bootstrap.PlaintextSecretFields`, which
  the diskless image build uses to refuse plaintext secrets in the installed
  platform config. No resolver or redactor walks it.
- **Never log**: `DeviceProfile.BMC.Password`, and the delivered
  `DeviceProfile.Config` (it is a full platform configuration and may embed
  secret references).
- **Do log freely**: `EKCert`. The MCP result formatter says so explicitly —
  *"an EK certificate is public key material carrying no secrets, so echoing it
  back lets operators audit which certificate is prestaged."*

## 9. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/sdn/`](../sdn/) — the implementation side of `SDNIntegration`
- [`docs/switch/`](../switch/) — the switch manager activation calls into
