# Threat model: go-trusted-platform

**Layer 5, the platform.** TP is the outermost trust boundary (handbook 04). It owns:

- fleet attestation: host, VM, container and registry;
- the SDN with x509/IDevID port authentication;
- zero-touch provisioning (ZTP): BMC, network boot, installer, first boot;
- the trusted authenticating reverse proxy and the edge gateway;
- tenancy, platform OPA, the OCI registry, DNS/DNSSEC, the MCP server and the web UI.

The binaries are `platformd` (control plane or worker), `gatewayd`, `platformctl`, `pxeboot`, `platform-initrd` and `deployer-pin` (handbook 15, 07).

**This repository is public** (IS-19).

**Status:** design-level. Code verification is owed.

## Scope

- **In scope:** all of the above, and the topologies:
  - A: all-in-one, embedded, gRPC on 63001;
  - B: split DB;
  - C: clustered.
- Local mode is incomplete. The P2P and Hosted modes are not started: their threats are in letstrust-p2p-network.md and letstrust-net.md.
- TP validates platform tokens and does not mint them (handbook 08 §PDP).

## Assets

| Asset | Notes |
|---|---|
| T1: golden PCR and IMA policy; the device registry | These decide who is trusted. |
| T2: EK, IAK and IDevID certificates | The device identity chain. |
| T3: BMC credentials | Redfish and IPMI, with rotation. |
| T4: Secure Boot custom keys (PK, KEK, db) and the UKI signing key | Whoever holds them boots anything. |
| T5: LUKS2 volume keys and the FIDO2 unlock binding | — |
| T6: the `X-TP-Identity-Token` signer | XKMS- or TPM-backed. Backends behind the proxy trust this JWT. |
| T7: compiled SDN and zone policy | OpenFlow rules, VLAN assignment, BGP/EVPN state. |
| T8: OCI registry content and per-layer DEKs | The DEKs are wrapped by quicbaas-managed keys. |
| T9: switch management credentials | Cisco Nexus over SSH. |
| T10: tenant isolation state | Per-tenant VLAN, keyspace, quota and DEK. |

## Actors

- **Legitimate:**
  - fleet operators;
  - tenants;
  - enrolled devices, hosts, VMs and containers;
  - legacy applications behind the proxy;
  - quicbaas agents;
  - LLM agents through the MCP server.
- **Adversaries:**
  - **an unauthenticated device on an access port**;
  - a rogue DHCP, TFTP or PXE responder on the provisioning VLAN;
  - an attacker with BMC network access;
  - an enrolled but compromised host;
  - a tenant reaching another tenant's VLAN;
  - a BGP peer injecting routes;
  - an Internet client at gatewayd;
  - a malicious backend behind the proxy;
  - a prompt-injected LLM using the MCP server.

## Trust boundaries

1. **Access port to the SDN.** The port goes Unconnected → Provisioning (VLAN 998) → Enrolled → Authorized (the production VLAN); a failure goes → Quarantined (VLAN 202) → Blocked.
2. **Provisioning network to the installer.** BMC, then iPXE/TFTP/HTTP, then the installer, UKI, LUKS2 and first boot.
3. **Internet to gatewayd and the proxy** (mTLS, DPoP, per-route attestation, OPA), then the proxy to the legacy backend (`X-TP-Identity-Token`).
4. **platformd to the switches and routers** (OVSDB, OpenFlow, BGP, Nexus SSH).
5. **Worker to control plane**: attestation quotes, re-attestation.
6. **TP to quicbaas, xkms and qrdb** through the SDK, plus **V35**: the layer guard allows any go-quicbaas path.
7. **Container registry clients**: TPM-attested only.

## Entry points

- The REST, gRPC (63001), QUIC and MCP APIs.
- The bootstrap seeder routes (IS-57).
- DHCP, TFTP and iPXE HTTP.
- Redfish and IPMI to the BMCs.
- gatewayd listeners.
- The OVSDB and OpenFlow controller ports; BGP sessions.
- The OCI registry API.
- DNS.
- The web UI.
- `platformctl`.

## Threats

| ID | STRIDE | Threat | Existing control (design) | Gap / question | Risk |
|---|---|---|---|---|---|
| TP-1 | E | **Unauthenticated bootstrap routes** on the full API surface: `POST /api/v1/devices/templates` and `.../templates/{id}/create-profile`. | — | **IS-57 (register).** A device profile sets the VLAN and ACLs, so an anonymous profile write steers port policy. | H |
| TP-2 | S | **Port admission on a forged or borrowed IDevID.** | IDevID chain from xkms `enroll-01`; issuing the certificate is the admission event. | It depends on go-xkms KM-1. Also: is the IDevID's private key proven to be TPM-resident at each port authentication (fresh TLS with a TPM key), or only at enrolment? A copied certificate and key from a decommissioned device would re-admit. Check revocation on decommission. | H |
| TP-3 | E | **Tenant and VLAN taken from X.509 fields** (`Subject.Organization`, `SerialNumber`). | Certificate issued by the platform CA. | Trusting `O` for tenancy is only as strong as the CA profile (go-xkms KM-2). A CSR-chosen `O` means a cross-tenant VLAN. | H |
| TP-4 | S/T | **Rogue PXE, DHCP or TFTP on VLAN 998** serves a hostile installer. | Secure Boot with custom keys; UKI. | TFTP and plain HTTP are unauthenticated. Make sure the iPXE chain verifies a signature (iPXE `imgtrust`) or uses HTTPS with a pinned CA, and that the UKI is signed by T4. Check that DHCP snooping or the OpenFlow rules block responders on access ports. | H |
| TP-5 | E | **BMC compromise** (Redfish or IPMI). IPMI 2.0 RAKP leaks hashes, and virtual media is a boot vector. | Credential rotation; vendor attestation (Supermicro, HPE, Dell). | Keep BMCs on an isolated management network; disable IPMI-over-LAN where Redfish works; check the Redfish TLS certificates (no InsecureSkipVerify); never log rotated credentials. | H |
| TP-6 | T | **Golden PCR policy poisoned**, or measurement-log replay. | Quote against golden PCRs plus the event log; IMA (PCR 10). | Who can write T1 (needs an `so` and `admin` split). The quote nonce must come from the verifier, and the event log must be replayed to match the quoted PCRs. A worker caching a quote must not satisfy a fresh-attestation route. | H |
| TP-7 | S | **vTPM (swtpm) trusted like hardware.** | VM attestor. | swtpm state lives on the host, so a host compromise gives every VM's identity. Mark VM evidence as host-rooted in policy, so it is never as strong as a hardware TPM. | M |
| TP-8 | T | **A BGP or EVPN peer injects routes or VTEPs**, which hijacks a tenant overlay. | GoBGP. | Peer authentication (TCP-AO or MD5 on interop), prefix filters, max-prefix limits, and a VTEP allowlist for VXLAN. | M |
| TP-9 | E | **OVSDB, OpenFlow or Nexus control channel takeover.** | — | OpenFlow and OVSDB over TLS with mutual authentication; the Nexus SSH host key pinned through deployer-pin (fail-closed, no TOFU). | M |
| TP-10 | S | **Proxy identity header spoofing.** A client sends its own `X-TP-Identity-Token`, or reaches a backend directly, bypassing the proxy. | Signed JWT; JWKS. | The proxy must strip any inbound identity header; backends must check `aud` and `exp` and accept only from the proxy network (a zone rule). Legacy apps that do not validate the JWT trust the network alone. | M |
| TP-11 | E | **OPA policy load error opens a route.** | Fail-closed: the proxy refuses to start or reload with an auth requirement it cannot enforce. | Good. Check policy-bundle signing (who can push OPA bundles) and the decision-log destination. | M |
| TP-12 | I | **Registry layer DEKs.** | Per-layer DEKs wrapped by quicbaas-managed keys. | **V36:** TP uses its own AES-GCM for OCI DEKs, not xkms. **V34:** the TP SDK exposes quicbaas `kmspb` `DEK()`. Consolidate into xkms. | M |
| TP-13 | E | **The layer guard admits any go-quicbaas path.** | layerguard and gatewayguard tests. | **V35:** a test imports `go-quicbaas/pkg/service`, and the guard allows every go-quicbaas path, so an internal import would pass review. | M |
| TP-14 | E | **MCP server for LLM agents.** A prompt-injected agent drives platform operations: port promotion, quarantine release, BMC actions. | Token `scp` check. | Mark destructive or admission-changing tools as needing a human-approved second factor; never let one MCP scope span both read and admit. | H |
| TP-15 | I | **LUKS2 keyslot downgrade.** argon2 is unsupported under FIPS, so volumes are created with pbkdf2. | FIDO2 unlock. | Iteration floor for pbkdf2 keyslots; whether the recovery keyslot is escrowed through qrdb Shamir or held loose. | M |
| TP-16 | D | **Quarantine as a weapon.** Forged attestation failures for another device move it to VLAN 202. | — | Quarantine decisions are taken only on the device's own signed evidence, never on a peer's report. | L |
| TP-17 | S | **DNS/DNSSEC zone-signing keys.** | — | Where the ZSK and KSK live (they should be xkms). DANE ownership is open (A10). | M |
| TP-18 | R | **Port-state and admission events unaudited.** | — | Every state transition goes to the chained audit, with the evidence hash. | L |

## Related register and boundary items

- **Register:** IS-57 (high, unauthenticated device template routes), IS-19, IS-16, IS-61, IS-44.
- **Boundary violations:** V5 (go.mod drift), V34, V35, V36.

## Recommendations (InfoSec proposes; Software applies)

1. **Fix IS-57 first:** mount the seeder routes behind authentication, or only in the first-boot window, bound to the admin certificate.
2. **Authenticate the boot chain end to end:** iPXE signature or HTTPS with a pinned CA, a signed UKI, DHCP snooping on access ports, and a written statement of what an attacker on VLAN 998 can do.
3. **Re-prove the TPM key at each port authentication**, not only at enrolment, and revoke the IDevID on decommission (feeds TP-2).
4. **Mark VM evidence as host-rooted** in golden-PCR policy (TP-7).
5. **Strip inbound identity headers** at the proxy; ship a backend verifier snippet for legacy apps (TP-10).
6. **Human-approve admission-changing MCP tools** (TP-14).
7. **Consolidate OCI DEK crypto into xkms** (V36, V34), and narrow layerguard to the SDK paths (V35).

## Code verification owed

- [ ] IS-57: the current state of the route mounting on `main`.
- [ ] The iPXE script, and whether it verifies (`imgtrust`) or uses plain HTTP (TP-4).
- [ ] `pkg/bmc` TLS verification and credential logging (TP-5).
- [ ] The source of the quote nonce and quote reuse across routes (TP-6).
- [ ] The proxy's handling of an inbound `X-TP-Identity-Token` (TP-10).
- [ ] MCP tool list and scopes (TP-14).

## Basis, method and common threats

### Basis and limits

- **What the models rest on.** They were built from the handbook (`../handbook/software/docs/` 00–23, and mostly 01, 04, 05, 07, 08, 10, 12, 15, 16, 17, 18, 22, 23) and from this repository's register.md. Each statement cites its section and register item (IS-n) or boundary-violation item (V-n, from handbook 18).
- **These models are design-level:** they were built from the design documents, not from a read of the source code. Each ends with a list of code verification still owed.
- **No secret values appear in any model.** Paths, shapes and evidence only.
- **Unconfirmed items stay here.** A threat in a model is a hypothesis until it is verified. Only a confirmed exposure goes into `register.md`, with a severity, an owner and a fix.

### Method

- **Decomposition.** For each model: the assets, the actors, the trust boundaries (handbook 04 §nesting: TP ⊃ quicbaas ⊃ xkms ⊃ qrdb ⊃ quicraft) and the entry points.
- **Threats.** STRIDE per boundary crossing and per entry point. Each threat names its existing control (as the design states it), its gap, and a risk rating.
- **Risk rating.** Impact × likelihood at the project's current stage (alpha, not yet exposed to customers unless stated):
  - **H**: key or tenant-data compromise, or a cross-tenant break, reachable by a realistic actor;
  - **M**: needs an insider, a prior foothold or an unusual configuration, or a lower-impact break;
  - **L**: defence in depth, or hygiene.
- **Recommendations** prefer go-enclave (in-memory material), go-xkms (keys and certificates), go-quicbaas (credentials resolved at use time) and go-trusted-platform (attestation decides who receives what), per `handbook/software/conventions/dogfooding.md`.

### Threats common to every model

These hold for all ten models and are not repeated in each one.

| ID | Threat | Evidence | Risk |
|---|---|---|---|
| C-1 | **Release tampering.** Releases are unsigned and replaceable, and a release tag has been moved once already. A consumer pinned by tag can receive different code. | IS-14 (go-xkms), IS-43 (go-qrdb) | H |
| C-2 | **Unsigned history on main.** The signatures rule was removed from the P1 rulesets, and one ruleset requires no signed commits. A forged or unsigned commit is not stopped at merge. | IS-44, IS-68 | M |
| C-3 | **Review gate not enforced.** A required check that the ruleset does not require can be bypassed by merge. | IS-65 (go-enclave). Check every P1 ruleset the same way. | M |
| C-4 | **Rewritten or hidden history still served.** Old lineages, blobs included, are still fetchable by SHA from GitHub, and fold refs sit outside the branch view. Secrets removed by a rewrite remain public. | IS-16, IS-61, IS-19 | M |
| C-5 | **CI host trust.** Host-local caches and shared builders written by PR jobs and read by main, and build entitlements on the host. | IS-60, IS-24 | M |
| C-6 | **Agentic SDLC injection.** Lane briefs and self-check lists can quote text from fork PRs and review titles, so a crafted title becomes an instruction to a coding agent. | N-7 and its addendum (report.md, relayed to Software) | M |
| C-7 | **Dependency vulnerabilities and private modules.** Known-vulnerable modules, and builds that need private modules (reproducibility and exposure). | IS-56 (mcp-go SSRF), IS-26 | M |
| C-8 | **Duplicated security primitives.** Parallel transports, storage engines, locked memory and SPKI-pin copies outside their owning project mean a fix in the owner does not reach the copy. | V23, V27, V31, V33, V41 (handbook 18) | M |
| C-9 | **FIPS posture drift.** FIPS is activated at runtime (handbook 04 FIPS ruling 1), so a non-FIPS curve or KDF can be selected silently when activation is missing. | handbook 04 rulings 1–8 | L |
