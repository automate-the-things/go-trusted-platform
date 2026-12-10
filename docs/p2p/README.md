# P2P network (letstrust.net)

> **Status: NORMATIVE** · Scope: the peer-to-peer network and the platform's part of it; SPEC row `p2p` (future) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only: nothing here is built. Each part is its own row in the [SPEC](../SPEC.md), and a row is built only once its provider and re-export rows exist ([implementation-order.md](implementation-order.md)). Questions that need the owner are in [open-decisions.md](open-decisions.md).

---

letstrust.net is the free tier of LetsTrust: go-trusted-platform's control
plane running on attested nodes that many operators run. A tenant opens an
account at any gateway, pre-registers devices, and the devices enrol and are
managed without the tenant running a server. No operator can read a tenant's
state, use a CA key or rewrite history.

This folder is the one plan for the network: what it is, how it is built,
which project owns each part, how it launches and in what order the work is
done. Lower projects hold the design of their own parts and link here.

## Offerings

| Offering | What it is | Built from |
|---|---|---|
| Self-run | Any go-trusted-platform deployment, in Local mode ([modes.md](modes.md)) | The open-source core |
| letstrust.net | The free tier: the peer-to-peer network these pages specify | The open-source core |
| letstrust.com | The paid SaaS: platforms hosted on secure hardware only (Arm TrustZone, AMD SEV, Intel TDX). The customer picks the platform, then the architecture, then memory, disk and networking, as on a hosting configuration page. It runs in colocation and on commercial cloud providers with compatible hardware | The open-source core |

- Both offerings stay at feature parity with the open-source core. No feature
  exists in only one of them; a divergence is a SPEC change.
- letstrust.com is not designed in these pages.
- Automate The Things, LLC sells the services; LetsTrust is the brand.

## Pages

| Page | What it covers |
|---|---|
| [architecture.md](architecture.md) | The layers, the stack, who must agree on what, the fault model, the trust layer, cells and the directory |
| [ownership.md](ownership.md) | What lives in go-trusted-platform and in each lower project; the seams; rejected alternatives; the old code |
| [contract.md](contract.md) | The compatibility contract: network identity, signed envelopes, schema rules, versions, devices in the field |
| [modes.md](modes.md) | Local, Hybrid and P2P modes; their scope and the moves between them |
| [admission.md](admission.md) | Accounts, operators and nodes: how each is created, admitted and removed |
| [claims.md](claims.md) | From an account to a provisioned device: the binding, the claim and its lifecycle |
| [signed-objects.md](signed-objects.md) | Signed device configuration and signed destructive commands |
| [roles-and-score.md](roles-and-score.md) | Roles, the network score and posture |
| [search.md](search.md) | Network search over published records |
| [ingress.md](ingress.md) | Anycast first contact, the move to site addresses, withdraw rules, denial of service |
| [launch-stages.md](launch-stages.md) | Testnet to open governance; entry and exit criteria; gates; where each gate is enforced |
| [implementation-order.md](implementation-order.md) | The build steps and the lower-layer prerequisites of each |
| [open-decisions.md](open-decisions.md) | Decisions the owner has not made, each with a recommendation |

## Rules that bind the design

1. **Layering.** go-quicraft, go-qrdb, go-xkms, go-quicbaas, go-trusted-platform.
   The platform imports only the go-quicbaas SDK and Layer 0 libraries. A lower
   feature it needs is a row in the owning project, a re-export row in
   go-quicbaas and a consumer row here ([SPEC](../SPEC.md), Boundaries).
2. **One cluster engine and one datastore per deployment.** No project starts a
   second Raft host or a second store.
3. **One owner per capability.** Peer discovery: go-qrdb. CA, ACME, signing and
   verification, attestation verification, transparency log, trust roots:
   go-xkms. Service registry and the service plane: go-quicbaas. Device
   lifecycle, provisioning, SDN, DNS, gateway: go-trusted-platform. Locked
   memory: go-enclave.
4. **The go-xkms CA is never replaced** by another project's CA.
5. **Standards first.** No hand-rolled cryptography; a draft is adopted at one
   pinned revision.
6. **Path to code.** A design page in each owning project, then SPEC rows with
   the seam on both sides, then lanes in stack order.
7. **No coin and no payments.** Nothing in the network carries a token, a
   currency, escrow or a reward.
8. **Public hygiene.** The company's ASN and allocated networks, host names and
   addresses are described in public repositories, never written.

## Terms

| Term | Meaning |
|---|---|
| Node | A machine admitted to the network by a hardware root of trust |
| Operator | Whoever runs nodes. Assumed hostile to availability and unable to enter a custody boundary |
| Tenant | A customer of the network: its account, administrators, devices and cell |
| Administrator | A person who acts for a tenant or an operator, holding a hardware authenticator |
| Gateway | A node running `gatewayd` that serves first contact on the anycast address |
| Cluster | One go-qrdb deployment: one Raft engine, one datastore |
| Cell | One tenant's control-plane state: its databases on go-qrdb's `raft` isolation rung and their replicas |
| Directory | The Kademlia overlay holding signed, expiring records |
| Trust log | The go-xkms transparency log, extended with this network's entry kinds |
| Co-signer | An independent party that signs a log checkpoint after checking it extends the last one it signed. Never called a witness: go-quicraft and go-qrdb use that word for a voting Raft member without a log |
| Pool | The set of nodes that together hold one CA key |
| Suite | One signature algorithm with its hash and key custody |
| Custody boundary | Hardware the operator cannot enter: a confidential VM, a TPM under a measurement-bound policy, a secure-world trusted application, an HSM or a secure element |
| Governed list | A list on the trust log that only a governance vote changes: measurements, suites, limits, feature activations, roles, key sets, qualifying hardware |
| Network ID | The hash of the network's genesis document |
| Enrolment code | An ACME External Account Binding credential the tenant's cell issues for one device ([eab](../eab/architecture.md)) |
