# Plan: slices of rows `attestation`, `sdn`, `tpm` and `device-enrollment`

## Rows

Slices of four rows of `docs/SPEC.md`: `attestation` (slices `standing-from-go-xkms` and `accepted-age-from-go-xkms`), `sdn` (the hold on quarantine), `tpm` (slices `ldevid-attested` and `tpm-auto-in-templates`) and `device-enrollment` (the fleet seam). The requirements are in the rows; this plan says what exists and orders the work. Every lower project is reached through the go-quicbaas SDK.

## Goal

A device's standing is one record, go-xkms's. The platform supplies evidence and devices, keeps the policies and every graded outcome on its network, and holds no re-attestation loop, standing, hold record or store of reference values of its own. A TPM's keys are configured by go-xkms's `auto`, and no platform binary knows a simulator.

## What exists today

| Where | What |
|---|---|
| `pkg/attestation/service/observer.go` (`RegisterObserver`, `RegisterDeviceVerdictObserver`, `notifyObservers`) | The platform's attestation service hands each verdict to its observers |
| `pkg/sdn/policy/quarantine_manager.go` (`NewQuarantineManager`), `pkg/daemon/commands/quarantine_init.go` | The quarantine manager: a warning moves a device to the quarantine zone, a severe failure blocks its port, a pass restores it. It places no hold outside the platform |
| `pkg/daemon/commands/device_lifecycle_init.go` (`wireDeviceLifecycle`, `reportingRefresher`) | The device lifecycle is given a re-attestation requester of the platform's own |
| `pkg/compute/network/auth.go:455` (`Reattest`), `types.go:223` (`ReattestConfig`), `types.go:418` (`NeedsReattest`) | A per-port re-attestation with its own interval, failure count and quarantine switch |
| `pkg/proxy/attestation.go:13` (`DefaultAttestationMaxAge`), `pkg/sdn/gateway/vtep_admission.go:25` (`DefaultOverlayVerdictMaxAge`), `pkg/sdn/gateway/anycast/origination.go:23` (`DefaultVerdictMaxAge`) | Three default accepted ages of the platform's own: 24 hours on a proxy route, 15 minutes for the overlay's admission and for the anycast origination |
| `pkg/api/daemon/idevid_ldevid.go:125` (`CreateLDevID`) | `ldevid create` refuses unless an IDevID is installed, a check made on the device. The CA then signs a plain request; nothing shows the CA that the key is in that TPM |
| 32 files under `configs/platform` with a `tpm:` block (`templates/dedicated`, `templates/high-availability`, `templates/single-node`, `cluster`, `standalone`) | Each writes every key by hand: handle, certificate handle, algorithm and signature algorithm for the EK, shared SRK, IAK, IDevID and platform SRK |
| `pkg/boot/commands/manager.go:238`, `pkg/firstboot/executor.go:139` | Set go-xkms's simulator field to false before the TPM is opened |
| `pkg/vtpm/tpm_provider.go:217`, `pkg/vtpm/target.go:164` | Pass and read the simulator field for a guest's TPM |
| `pkg/app/app.go:1794`, `:2255`, `pkg/app/tpm_seal_guard.go:98` | Read the simulator field at start and in the seal guard |
| `pkg/api/daemon/tpm_grpc_service.go:150`, `pkg/api/quic/tpm_handlers.go:429`, `pkg/api/daemon/mcp_service.go:3019`, `pkg/api/tpmattrs/attrs.go:161` | The TPM information verbs answer `is_simulator` from that field |
| `Makefile:195` to `:200` (`WITH_TPM_SIMULATOR`), `scripts/release-assets.sh:147` | A build switch compiles go-xkms's in-process simulator into the server the console's end-to-end tests run against |

## Design decisions

| Decision | Reason |
|---|---|
| **One standing, go-xkms's.** The platform's attestation service keeps collecting what only the platform can collect (the boot chain, IMA, the VMs) and hands it to go-xkms's keeper; it stops deciding standing | One Verifier and one standing for the stack |
| **Two ways in, one record.** A device that runs `platformd` answers go-xkms's challenges. A device that runs nothing of the platform's is asked by go-xkms's engine, with the platform's device list and connections | The engine takes devices and connections from the platform |
| **A platform node is active by default.** The keeper's timer runs in `platformd`. An operator may make a node passive in go-xkms's setting; the platform adds no setting | An idle node keeps fresh evidence, and a change on it is seen within the window |
| **One accepted age, go-xkms's.** The proxy, the overlay's admission and the anycast origination default to go-xkms's freshness window, and a route or an operator may set a shorter age | One number for the stack; evidence past the window has no standing anywhere |
| **The quarantine manager listens and holds.** It acts on go-xkms's standing event, and when it quarantines or blocks it places a hold as the source `platform`; it lifts only that hold | The device leaves the switch port and every connection together, and no other source's hold is lifted |
| **The per-port re-attestation and its interval go** once the standing event drives the port | Two loops would give two answers |
| **`ldevid create` uses ACME `device-attest-01`.** The IAK certifies the new key, so the CA sees proof | One way to make an LDevID in the stack |
| **Templates write `auto: true` per key block** and the IDevID's model and serial. A key block that is absent is not touched | The choice of algorithm and handle is go-xkms's |
| **The simulator field has no reader left in the platform.** The TPM information verbs answer where the device is; the `is_simulator` answer goes with the field | go-xkms keeps the in-memory simulator in test code only |

## Class

Complex: it moves a decision the platform makes today to a lower layer, changes what a certificate request proves, and rewrites every configuration template.

## Blocked by

Each slice waits on a go-quicbaas pin that re-exports the go-xkms row it names: `standing-from-go-xkms` and the hold on go-xkms `attestation-keeper` and `identity-standing` (which rests on go-qrdb `holds`); `accepted-age-from-go-xkms` on slice `standing-from-go-xkms`, because evidence renewed on the platform's present schedule would be older than the window between two rounds; `ldevid-attested` on go-xkms `acme-order-profile`; `tpm-auto-in-templates` on go-xkms `tpm-auto-configuration`. The swtpm half of `tpm-auto-in-templates` waits on nothing.

## Slices

| Slice | Row | What it delivers |
|---|---|---|
| `standing-from-go-xkms` | `attestation` | `platformd` runs go-xkms's keeper and hands it the platform's evidence. The platform registers its device list and connections with go-xkms's engine for devices that run nothing of its own. The attestation service's observers are fed from the standing event. `ReattestConfig`, `NeedsReattest` and the lifecycle's own requester are removed after the acceptance passes |
| `accepted-age-from-go-xkms` | `attestation` | The three default ages of the platform's own go. Where a route, `defaults.attestation-max-age` or `verdict-max-age` gives no age, the accepted age is go-xkms's freshness window, read through the go-quicbaas SDK. The templates under `configs/platform` that write `verdict-max-age: 15m` lose the line. The pages of `docs/proxy`, `docs/gateway`, `docs/device-templates.md` and `docs/architecture/deployment-reference.md` that state 24 hours or 15 minutes state the window |
| hold on quarantine | `sdn` | The quarantine manager places the hold when it quarantines or blocks and lifts it when it restores |
| `ldevid-attested` | `tpm` | `CreateLDevID` orders the certificate by `device-attest-01`; the plain-request path is removed |
| `tpm-auto-in-templates` | `tpm` | The 32 files carry `auto: true` per key block and the device's model and serial. The eleven readers of the simulator field and the `is_simulator` answer go. `WITH_TPM_SIMULATOR` and its use in `scripts/release-assets.sh` go; the console's end-to-end server is started against swtpm |
| fleet seam | `device-enrollment` | A platform device that is to be a fleet node orders its fleet LDevID with the IAK the platform's enrollment issued; the platform's hooks decide no fleet order |

## Tests

| Slice | Tests |
|---|---|
| `standing-from-go-xkms` | A device whose measurement changes loses standing in go-xkms and is quarantined by the platform from the one event; a device that passes again is restored; no code path of the platform starts a re-attestation of its own |
| `accepted-age-from-go-xkms` | With no age given, a proxy route, a VTEP admission and an anycast origination each accept evidence inside go-xkms's window and refuse evidence older than it; a changed window changes all three; a shorter age on a route is applied; with go-xkms out of reach, an admission lasts until its evidence passes the accepted age and no longer |
| hold on quarantine | A blocked device is refused on every connection of the stack within go-xkms's stated bound; restoring it lifts the platform's hold and leaves another source's hold in place |
| `ldevid-attested` | A request for a key that is not in the TPM that holds the IDevID is refused by the CA |
| `tpm-auto-in-templates` | Every template loads and provisions a TPM that has no RSA-PSS with ECDSA keys; a release binary holds no simulator package; the console's end-to-end suite passes against swtpm |
| fleet seam | A platform-enrolled device joins a go-quicbaas fleet with nothing done to its TPM |

## Out of scope

- The Verifier, the standing record, the hold mechanism and the reference-values store: go-xkms and go-qrdb.
- Policies and graded outcomes: they stay in row `policy-engines` and on the platform's SDN.
- A guest's virtual TPM run by go-xkms's supervisor: rows `vtpm` and `in-guest-vtpm`.
