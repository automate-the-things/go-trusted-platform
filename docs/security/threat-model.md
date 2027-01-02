# Threat model

> **Status: REFERENCE** · Last verified: 2026-12-23
> The assets, actors, trust boundaries and threats of the product, and what the operator must do.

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
- `pxeboot`, `platform-initrd`, `deployer-pin` and `deploy-agent`.

This threat model covers the product as an operator deploys it and as tenants, devices and users use it.

## Security properties the product provides

- **Measured launch and attestation.**
  - TPM quotes are checked against the PCR baseline of the device profile, under a nonce the verifier issued.
  - The control plane collects and verifies each node's evidence on a schedule ([attestation](../attestation/architecture.md)).
- **Hardware device identity.**
  - Every device has an EK, an IAK and an IDevID certificate chain.
- **Port authentication.** Each access port moves through these states:
  - unconnected;
  - provisioning;
  - enrolled;
  - authorised.

  A zone mismatch moves the port to quarantine. An expired or revoked certificate blocks it ([802.1X](../sdn/engineering.md#8021x-port-authentication-in-the-policy-engine)).
- **A secure boot chain.** Secure Boot with the operator's own keys, a signed unified kernel image, and LUKS2 volumes unlocked with FIDO2.
- **An authenticating reverse proxy.**
  - It enforces the platform's own policy itself (mutual TLS, DPoP, per-route attestation requirements, OPA policy, and route scopes checked against the caller's platform token), without asking go-qrdb's decision point.
  - It fails closed: it refuses to start or reload with a policy it cannot enforce.
  - The proxy strips inbound identity headers and sets its own.
- **Tenant boundary.** Users, groups, roles and policies belong to a tenant, a caller acts only on its own tenant, and each tenant has quotas. A tenant has no network of its own ([tenant](../tenant/architecture.md)).
- **An OCI registry that stores encrypted images.** Layers are encrypted in the ocicrypt format before they are pushed, with their keys in go-xkms; the registry does not decrypt them ([registry](../registry/architecture.md)).
- **Fail-closed host-key pinning** (`deployer-pin`), with no trust on first use.
- **DNSSEC** for platform zones.

## Scope

### Deployment models

- **A: all-in-one.** One node, with the database embedded.
- **B: clustered.** Several control-plane nodes and workers, one cluster. Each control-plane node holds the database and the key service; a tenant's own nodes are its serving set in that cluster.

### Assets

| Asset | Notes |
|---|---|
| PCR baselines; the device registry | They decide which devices are trusted. |
| EK, IAK and IDevID certificates | The device identity chain. |
| BMC credentials | — |
| Secure Boot keys (PK, KEK, db) and the image signing key | Whoever holds them decides what boots. |
| LUKS2 volume keys and FIDO2 unlock bindings | — |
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
| T1 | Elevation of privilege | Device templates or profiles, which set VLANs and ACLs, are changed without authorisation. | The administrative API requires a platform token with the right scope, decided by the single authorisation point. | — | Keep the management API on the management network. Complete first boot before connecting access ports. |
| T2 | Spoofing | A device is admitted with a forged or borrowed IDevID. | The IDevID chain is issued by go-xkms after TPM attestation, and its key is TPM-resident. | A certificate and key copied from a retired device stay a risk while the certificate is not revoked. | Revoke a device's certificate and clear its TPM when you decommission it. |
| T3 | Elevation of privilege | A device lands in another tenant's network because the tenant is read from certificate fields. | Tenant membership is an IAM record, not a certificate field, and certificates come only from the platform CA. | — | Use the platform CA only for platform identities. |
| T4 | Spoofing, Tampering | A rogue PXE, DHCP or TFTP responder serves a hostile installer. | Secure Boot with the operator's keys and a signed unified kernel image; measured boot shows any deviation at attestation. | Plain TFTP and HTTP stages are unauthenticated; Secure Boot verifies only the signed image. | Isolate the provisioning network. Enable DHCP snooping on the switches. Enrol your own Secure Boot keys. |
| T5 | Elevation of privilege | A BMC is compromised over Redfish or IPMI. | The BMC certificate is pinned at enrollment, and BMC credentials are references to the KMS. | BMC firmware is outside the platform's control. | Put BMCs on an isolated management network. Disable IPMI over LAN where Redfish is available. Install valid certificates on BMCs. Rotate BMC passwords; the platform does not schedule that. |
| T6 | Tampering | A PCR baseline is poisoned, or an old quote is replayed. | A quote carries the verifier's nonce, and its PCRs are checked against the baseline. No API writes the baseline. | A profile without a baseline takes it from the first quote that passes every other check. | Bring a device up in a known good state before its first quote. Review every `pcr_baseline_captured` event. |
| T8 | Tampering | A BGP or EVPN peer injects routes or tunnel endpoints and hijacks a tenant overlay. | BGP and EVPN peers are configured explicitly, and a peer exchanges only the unicast prefixes its allowlists admit; EVPN routes are admitted only by route target. | Routing trust depends on peer configuration. | Set `import-allow`, `export-allow` and `max-prefixes` on every peer. Use MD5 session authentication, which FIPS builds refuse; there, isolate the peering network ([BGP](../sdn/bgp/user.md)). |
| T9 | Elevation of privilege | The OVSDB, OpenFlow or switch-management channel is taken over. | Switch SSH host keys are pinned fail-closed with `deployer-pin`. | — | Keep control channels on the management network. |
| T10 | Spoofing | A client forges the identity header, or reaches a backend directly and bypasses the proxy. | The proxy strips inbound identity headers and sets its own. | A backend reachable without the proxy trusts whatever headers reach it. | Accept backend connections only from the proxy. |
| T11 | Elevation of privilege | A policy load error opens a route. | The proxy fails closed: it refuses to start or reload with a requirement it cannot enforce. | Whoever can publish policy bundles decides access. | Restrict who can publish policy bundles. |
| T12 | Information disclosure | Registry layers or their keys are exposed. | Encrypted layers stay encrypted in the registry; their keys are in go-xkms. | The registry does not encrypt an image that is pushed in plain text. | Encrypt images before you push them. Restrict registry administration. |
| T13 | Elevation of privilege | An LLM agent steered by prompt injection drives admission or quarantine through the MCP server. | Every tool call is checked against the token's scope. | Anything within the agent's scopes is reachable. | Give agents separate read and admission scopes, and grant admission scopes rarely. |
| T14 | Information disclosure | LUKS2 key slots are weakened, for example PBKDF2 under FIPS. | FIDO2 unlock. | — | Protect recovery keys as root secrets. |
| T16 | Spoofing | DNSSEC signing keys are stolen and zones forged. | DNSSEC signing. | — | Run a key ceremony for the key-signing key. |

## Out of scope

- Guests of a confidential class, for which the host and the hypervisor are outside the trusted base: [confidential-node/threat-model.md](../confidential-node/threat-model.md).
- The peer-to-peer and hosted network modes, which have their own models.
- Switch, router and BMC vendor firmware.
- Tenant workloads and their own application security.
- Physical security of the data centre.
- The build and release process of the product.
