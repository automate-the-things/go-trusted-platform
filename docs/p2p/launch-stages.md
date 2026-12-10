# P2P network — Launch stages

> **Status: NORMATIVE** · Scope: row `launch-stages` (`future`) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Numeric criteria are governed parameters, set in each owning project's engineering page from the stage 0 load tests and then voted onto the governed list.

---

No stage changes a format or a protocol. Only governed lists change: which
measurements, hardware, roles, seats and features are allowed. The
compatibility contract ([contract.md](contract.md)) is frozen at stage 1;
before it, formats change freely.

## 1. Stages

| Stage | Open to everyone | Company-run |
|---|---|---|
| 0. Testnet | Invited operators and tenants, on a separate network ID; formats may still break | Everything else |
| 1. Public launch (contract frozen) | Join with qualifying hardware; publish services and resources; appear in search; run Hybrid mode; open an account and enrol devices; serve as a co-signer | Hosted cells, CA issuers, log nodes, gateways, governance |
| 2. Open hosting | Host cells and hold CA issuer seats, by rule or by vote | Gateways, the governance majority |
| 3. Open governance | Governance seats | The ASN and the anycast prefix |

Stages 2 and 3 are committed only once open decision D10 is answered.

## 2. Entry and exit criteria

| Stage | Entry | Exit to the next stage |
|---|---|---|
| 0 | Steps A to G of [implementation-order.md](implementation-order.md) done for the rows stage 0 uses; the testnet genesis ceremony held and its genesis document published; at least two company sites announcing; a hosting cluster whose nodes span at least two sites; a co-signer set meeting `2t - n > f`; at least one invited operator admitted | Every gate in §3 met; the testnet has run clean for the soak length (D16): no lost tenant data, no undetected fork, no outage longer than the stated target |
| 1 | The stage 1 gates (§3); the production genesis ceremony held | Every gate in §3 for stage 2 met; the stage 1 service-level targets held for the soak length |
| 2 | The stage 2 gates | The stage 3 gates, once D10 sets them |

A minimum stage 0 run: a tenant with no server opens an account, enrols a
server-class device and a microcontroller-class device, changes their
configuration and sends a signed command; an invited operator's node joins and
hosts a replica.

## 3. Gates

Before stage 1:

- The contract proven by test vectors and the compatibility matrix in CI.
- One rehearsal on the testnet of each of: an upgrade, a feature activation, a
  share refresh, a resharing, a governance key rotation, a disaster recovery, an
  anycast failover and a verifier outage.
- A fault-injection soak on go-qrdb's `cluster-verification` harness; a
  directory simulation at tens of thousands of nodes under churn with a stated
  share of hostile nodes; a BGP lab test of failover and flapping; an enrolment
  storm.
- Formal models of reconfiguration, refresh, resharing and the co-signer quorum
  rule.
- An independent security audit of the trust layer.
- Reproducible builds and an SBOM for every governed image.
- Confidentiality of hosted cells as open decision D5 settles it.
- Platform version 1: the contract freezes at that release.
- Legal terms in place (open decision D15); trust-log and governance recovery
  designed; first limits set; observability in place: a public
  network status, log monitors that detect a split view, a tenant's view of who
  hosts its cell.

Before stage 2:

- Confidential-VM attestation shipped (`sev-snp`; the verifier in go-xkms).
- Two hardware vendors available, so a cell's replicas span vendors.
- Robust threshold signing in go-xkms.
- Isolation and resource limits between cells on one node
  ([architecture.md](architecture.md) §7).
- Open decision D10 answered.

## 4. Where each gate is enforced

The layer that owns a capability refuses it when the governed lists do not
allow it; the platform reading a list is never the only check.

| Capability | Enforced by |
|---|---|
| Hosting a cell replica | go-qrdb placement |
| CA issuer seat, log node, co-signer | go-xkms |
| Governed feature activation | go-qrdb |
| Gateway announcement | `gatewayd` |
| Hybrid join, account creation | go-trusted-platform, over go-xkms admission |

The platform reads the stage through the go-quicbaas SDK and offers in its
screens and API only what the lists allow.
