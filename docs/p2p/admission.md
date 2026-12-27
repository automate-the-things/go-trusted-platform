# P2P network — Accounts, operators and nodes

> **Status: NORMATIVE** · Scope: rows `network-admission` and `p2p-mode` (`future`) · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. Identities, factors and certificates are the lower layers'; this page states the flows the platform runs over them.

---

## 1. Accounts

An account is a tenant with its first administrator. There is no account
without a tenant, and in P2P mode no tenant without a cell.

1. A person reaches any gateway on the anycast address ([ingress.md](ingress.md)).
2. They register a hardware authenticator (FIDO2) as the tenant's first
   administrator, through go-quicbaas IAM. A hardware authenticator is
   required, because destructive commands need an administrator's hardware-key
   signature ([signed-objects.md](signed-objects.md) §2).
3. The gateway asks for a cell. Placement picks a hosting cluster; at stage 1
   every hosting cluster is company-run ([launch-stages.md](launch-stages.md)).
4. The cell is created: the tenant's own isolated store on the `raft` rung, its
   location published as a `cell-location` record.
5. The tenant's recovery key is split and the shares are given to the tenant's
   administrators. The cell holds none of them.

| Failure | Result |
|---|---|
| Authenticator registration fails or is not a hardware authenticator | No tenant is created |
| No hosting cluster has room | Typed error; nothing is created |
| Cell creation fails after the administrator registered | The tenant is removed; the step is retried from 1 |
| Account-creation limit reached for the client address or authenticator | Refused before any work; go-qrdb's pre-authentication rate limit is the mechanism |

Recovery: another administrator adds a replacement authenticator. With every
authenticator lost, a quorum of recovery shares enrols a new administrator.
With both lost, the tenant is lost: no operator can open the cell.

Account limits (accounts per client address and per authenticator, cells per
tenant) are governed parameters; their first values are set in each owning project's engineering page from the stage 0 load tests and then voted onto the governed list.

## 2. Operators

- An operator is an account whose administrators sign node admission requests.
  The operator's identity is that account.
- Every admission entry names its operator, so roles, scores and delist entries
  apply per node and per operator ([roles-and-score.md](roles-and-score.md)).
- Operators sign the operator terms before their first node is admitted
  (open decision D15).

## 3. Nodes

A node is admitted on a hardware root of trust that is used once per network.

1. The node boots a release whose measurement is on the governed list.
2. It builds an `admission-request` ([contract.md](contract.md)) naming its
   operator, signed by an operator administrator, and enrols with the network
   CA by ACME `device-attest-01`, presenting its attestation evidence.
3. The go-xkms verifier appraises the evidence against the governed lists:
   measurement, qualifying hardware, firmware floor.
4. go-xkms checks the hardware-root uniqueness value against the log. A root
   already admitted on this network is refused.
5. The network CA issues the admission certificate. The node's ID is the
   digest of its public key.
6. go-xkms appends the admission and uniqueness entries. The admission counts
   only under the next co-signed checkpoint.

States:

| State | Enters when | Leaves when |
|---|---|---|
| Requested | The request is received | Admitted, or refused with a typed error |
| Admitted | The entry is under a co-signed checkpoint | Suspended or revoked |
| Suspended | A continuous-attestation verdict fails, or its age passes the governed maximum | A fresh passing verdict |
| Revoked | A revocation entry: operator withdrawal, a governance vote, or a measurement retired with no upgrade within the window | Never; the hardware root stays used |

A suspended node keeps its records but holds no role and serves no cell. A node
whose verdict cannot be refreshed because the verifier is unreachable is not
suspended until the governed grace window passes ([ingress.md](ingress.md) §4).

| Refusal | Typed error |
|---|---|
| Measurement not on the governed list | measurement not admitted |
| Hardware class not on the qualifying list | hardware does not qualify |
| Hardware root already admitted | hardware root already used |
| Request not signed by an administrator of the named operator | operator signature invalid |
| Network ID mismatch | wrong network |

## 4. Qualifying hardware

Which hardware classes qualify for admission is a governed list. A class is a
value from go-xkms's registry of evidence formats; a new hardware platform is
a new registered format with its trust anchor and reference values, with no
change to admission. The cell-host and workload-host roles require a
confidential class. Which classes are first on the list for each role is open
decision D7. Whatever qualifies must stop one cloud account
from minting many nodes: a virtual TPM qualifies only inside a confidential VM
whose report the verifier appraises.

Roles need more than admission: a role key must meet the custody rule
([architecture.md](architecture.md) §6.1).
