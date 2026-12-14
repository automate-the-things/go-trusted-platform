# go-trusted-platform threat model

go-trusted-platform is the outermost trust boundary of the platform. It provides:

- fleet attestation for hosts, VMs, containers and the registry;
- a software-defined network with X.509 and IDevID port authentication;
- zero-touch provisioning: BMC, network boot, installer and first boot;
- an authenticating reverse proxy and an edge gateway;
- tenancy, platform policy (OPA), an OCI registry, DNS with DNSSEC, an MCP server and a web UI.

Its binaries are:

- `platformd`: the control plane or a worker;
- `gatewayd`: the edge gateway;
- `platformctl`: the operator CLI;
- `pxeboot`, `platform-initrd` and `deployer-pin`.

This threat model is built from the product design. It covers the product as an operator deploys it and as tenants, devices and users use it. A control marked **planned** is part of the design; do not rely on it until the release notes for your version say it is available.

## Security properties the product provides

- **Measured launch and attestation.**
  - TPM quotes are checked against a golden PCR and IMA policy, with the event log replayed.
  - Workers are re-attested while they run.
- **Hardware device identity.**
  - Every device has an EK, an IAK and an IDevID certificate chain.
  - Issuing the certificate is the admission event.
- **Port authentication.** Each access port moves through these states:
  - unconnected;
  - provisioning;
  - enrolled;
  - authorised.

  A failure moves the port to quarantine, then to blocked.
- **A secure boot chain.** Secure Boot with the operator's own keys, a signed unified kernel image, and LUKS2 volumes unlocked with FIDO2.
- **An authenticating reverse proxy.**
  - It enforces mutual TLS, DPoP, per-route attestation requirements and OPA policy.
  - It fails closed: it refuses to start or reload with a policy it cannot enforce.
  - Backends receive a signed identity token.
- **Tenant isolation.** Each tenant has its own VLAN, keyspace, quota and data-encryption key.
- **An attested-only registry.** Only TPM-attested clients can pull, and each image layer is encrypted with its own key.
- **Fail-closed host-key pinning** (`deployer-pin`), with no trust on first use.
- **DNSSEC** for platform zones.

## Scope

### Deployment models

- **A: all-in-one.** One node, with the database embedded.
- **B: split database.** The control plane uses a separate go-qrdb.
- **C: clustered.** Several control-plane nodes and workers.

### Assets

| Asset | Notes |
|---|---|
| Golden PCR and IMA policy; the device registry | They decide which devices are trusted. |
| EK, IAK and IDevID certificates | The device identity chain. |
| BMC credentials | — |
| Secure Boot keys (PK, KEK, db) and the image signing key | Whoever holds them decides what boots. |
| LUKS2 volume keys and FIDO2 unlock bindings | — |
| The proxy's identity-token signing key | Backends trust the tokens it signs. |
| Compiled network policy | Flow rules, VLAN assignment, BGP and EVPN state. |
| Registry content and per-layer keys | — |
| Switch management credentials | — |
| Tenant isolation state | — |

### Actors

- **Legitimate:**
  - fleet operators and tenants;
  - enrolled devices, hosts, VMs and containers;
  - applications behind the proxy;
  - platform agents;
  - LLM agents through the MCP server.
- **Adversaries:**
  - an unauthenticated device on an access port;
  - a rogue DHCP, TFTP or PXE responder on the provisioning network;
  - an attacker with network access to the BMCs;
  - an enrolled host that has been compromised;
  - a tenant reaching for another tenant's network;
  - a BGP peer that injects routes;
  - an Internet client at the gateway;
  - a malicious backend behind the proxy;
  - an LLM agent steered by prompt injection.

### Trust boundaries

1. **An access port to the network,** governed by the port state machine.
2. **The provisioning network to the installer:** BMC, network boot, installer, unified kernel image, LUKS2, first boot.
3. **The Internet to the gateway and proxy,** and the proxy to its backends.
4. **The control plane to switches and routers:** OVSDB, OpenFlow, BGP and switch SSH.
5. **Workers to the control plane:** quotes and re-attestation.
6. **The platform to go-quicbaas, go-xkms and go-qrdb,** through their SDKs.
7. **Registry clients to the registry.**

### Entry points

- The REST, gRPC, QUIC and MCP APIs, and the web UI.
- DHCP, TFTP and network-boot HTTP.
- Redfish and IPMI to the BMCs.
- The gateway listeners.
- The OVSDB and OpenFlow controller ports, and BGP sessions.
- The OCI registry API.
- DNS.
- `platformctl`.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Elevation of privilege | Device templates or profiles, which set VLANs and ACLs, are changed without authorisation. | The administrative API requires a platform token with the right scope, decided by the single authorisation point. **Planned:** bootstrap seeding of templates is limited to the first-boot window and bound to the administrator certificate. | — | Keep the management API on the management network. Complete first boot before connecting access ports. |
| T2 | Spoofing | A device is admitted with a forged or borrowed IDevID. | The IDevID chain is issued by go-xkms after TPM attestation, and its key is TPM-resident. **Planned:** proof that the key is still in the TPM at every port authentication, and revocation of the IDevID on decommission. | A certificate and key copied from a retired device are a risk until they are revoked. | Revoke a device's certificate and clear its TPM when you decommission it. |
| T3 | Elevation of privilege | A device lands in another tenant's network because the tenant is read from certificate fields. | Certificates come only from the platform CA. **Planned:** the CA profile sets the tenant field; a requester never chooses it. | — | Use the platform CA only for platform identities. |
| T4 | Spoofing, Tampering | A rogue PXE, DHCP or TFTP responder serves a hostile installer. | Secure Boot with the operator's keys and a signed unified kernel image; measured boot shows any deviation at attestation. **Planned:** verified network-boot images (signature or HTTPS with a pinned CA), and flow rules that block responders on access ports. | Plain TFTP and HTTP stages are unauthenticated until the signed image is verified. | Isolate the provisioning network. Enable DHCP snooping on the switches. Enrol your own Secure Boot keys. |
| T5 | Elevation of privilege | A BMC is compromised over Redfish or IPMI. | BMC credentials are rotated, and vendor attestation is used where the hardware supports it. **Planned:** strict TLS verification for Redfish. | BMC firmware is outside the platform's control. | Put BMCs on an isolated management network. Disable IPMI over LAN where Redfish is available. Install valid certificates on BMCs. |
| T6 | Tampering | Golden policy is poisoned, or an old quote is replayed. | Quotes are checked against the golden PCRs with the event log replayed, plus IMA. **Planned:** a fresh verifier nonce on every route that needs fresh attestation. | Whoever can write golden policy decides what is trusted. | Split the right to change golden policy between roles (`so` and `admin`). Review every change. |
| T7 | Spoofing | A VM's software TPM is trusted as if it were hardware. | VM attestation is a separate attestor. **Planned:** VM evidence is marked as rooted in its host, so policy never weighs it like a hardware TPM. | A compromised host controls its VMs' software TPMs. | Weigh VM evidence below hardware evidence in policy. |
| T8 | Tampering | A BGP or EVPN peer injects routes or tunnel endpoints and hijacks a tenant overlay. | BGP and EVPN peers are configured explicitly. | Routing trust depends on peer configuration. | Use TCP-AO (or MD5 for interoperability), prefix filters, maximum-prefix limits and a VTEP allowlist. |
| T9 | Elevation of privilege | The OVSDB, OpenFlow or switch-management channel is taken over. | Switch SSH host keys are pinned fail-closed with `deployer-pin`. **Planned:** mutually authenticated TLS on OpenFlow and OVSDB. | — | Keep control channels on the management network. |
| T10 | Spoofing | A client forges the identity header, or reaches a backend directly and bypasses the proxy. | Backends receive a signed JWT, verifiable against the JWKS. **Planned:** the proxy strips any inbound identity header. | An application that does not verify the token trusts the network alone. | Make backends check the token's `aud` and `exp`, and accept connections only from the proxy network. |
| T11 | Elevation of privilege | A policy load error opens a route. | The proxy fails closed: it refuses to start or reload with a requirement it cannot enforce. **Planned:** signed policy bundles. | Whoever can publish policy bundles decides access. | Restrict who can publish policy bundles, and keep decision logs. |
| T12 | Information disclosure | Registry layers or their keys are exposed. | Each layer is encrypted with its own key under platform-managed wrapping keys, and only attested clients can pull. **Planned:** wrapping keys held in go-xkms. | — | Restrict registry administration. |
| T13 | Elevation of privilege | An LLM agent steered by prompt injection drives admission or quarantine through the MCP server. | Every tool call is checked against the token's scope. **Planned:** human approval for tools that change admission or release quarantine. | Anything within the agent's scopes is reachable. | Give agents separate read and admission scopes, and grant admission scopes rarely. |
| T14 | Information disclosure | LUKS2 key slots are weakened, for example PBKDF2 under FIPS. | FIDO2 unlock. **Planned:** an iteration floor for PBKDF2 key slots, and recovery keys escrowed through the go-qrdb Shamir ceremony. | — | Protect recovery keys as root secrets. |
| T15 | Denial of service | Forged failure reports move a healthy device into quarantine. | **Planned:** quarantine is decided only on the device's own signed evidence, never on a peer's report. | — | Review quarantine events. |
| T16 | Spoofing | DNSSEC signing keys are stolen and zones forged. | DNSSEC signing. **Planned:** zone-signing keys held in go-xkms. | — | Run a key ceremony for the key-signing key. |
| T17 | Repudiation | Port-state and admission changes cannot be traced. | **Planned:** every state transition recorded in the chained audit log, with a hash of the evidence. | — | Forward audit events to an external store. |

## Out of scope

- The peer-to-peer and hosted network modes, which have their own models.
- Switch, router and BMC vendor firmware.
- Tenant workloads and their own application security.
- Physical security of the data centre.
- The build and release process of the product.
