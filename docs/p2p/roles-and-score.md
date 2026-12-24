# P2P network — Roles, score and posture

> **Status: NORMATIVE** · Scope: posture (§4); roles and the score are letstrust.net rows `roles`, `pool-selection`, `reputation-score` and `reputation-gates` · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Design only. The score function lives with the log in go-xkms; decisions and presentation are the platform's.

---

## 1. Roles

| Role | Does | Granted by |
|---|---|---|
| Cell host | Holds cell replicas | Rule |
| Co-signer | Co-signs log checkpoints | Seat |
| Log node | Holds the trust log's Raft group | Seat |
| CA issuer | Holds a CA share or a pool key | Seat |
| Scanner | Runs posture scans (§4) | Rule |
| Workload host | Runs another party's units | Rule |
| Gateway | Serves first contact on the anycast address | Seat |
| Governance | Votes on governed lists | Seat |

- **Rule roles.** Governance votes a rule per role: the qualifying hardware
  class, the custody class where a role key is involved, the governed
  measurement, a minimum score, the launch stage. A node that meets the rule
  holds the role; there is no vote per node.
- **Seat roles.** Governance votes each holder by name (an operator and its
  nodes), up to the seat count on the governed list.
- **Revocation.** A rule role lapses as soon as its node stops meeting the
  rule: a failed or stale verdict, a score below the floor, a retired
  measurement. A seat is removed by a vote, or lapses with the node's
  admission ([letstrust.net `docs/admission.md`](README.md)).
- **Enforcement.** The capability's owner refuses a node without the role:
  go-qrdb placement for cell hosts, go-quicbaas placement for workload hosts,
  go-xkms for co-signers, issuers and log nodes, `gatewayd` for gateways
  ([letstrust.net `docs/launch-stages.md`](README.md)).
- **Workload hosts.** The rule's hardware class is a confidential class
  (among the shipped evidence formats, `sev-snp` or `tdx`), read with the node-image measurement from the node's
  capability record ([contract.md](contract.md) §12). A node without
  confidential hardware never holds the role, and no other party's unit is
  placed on a node without it (row `workload-host-role`).

## 2. The score

A deterministic, public function of the trust log at a checkpoint. Anyone
recomputes it; no node reports its own.

| Requirement | Rule |
|---|---|
| Inputs | Only log entries: admission age, logged attestation verdicts and their gaps, co-signatures present on checkpoints, ceremony participation, revocation and delist entries |
| Not inputs | Anything a node or operator states about itself; one party vouching for another; uptime or duties no log entry proves |
| Output | A value in [0, 1] per node and per operator, with the checkpoint and the rule-set version it was computed at |
| Rule set | Weights and formula in a governed list, versioned |
| Many nodes, one party | The operator score is computed over all of its nodes, so running more nodes does not raise it |

Uses: the minimum score in role rules (§1); ranking in search
([letstrust.net `docs/posture-search.md`](README.md)); placement preference among qualifying hosts. An
operator hosts for paid hosting settled outside the network, evidenced by
usage records ([contract.md](contract.md) §13); the network carries no coin
or payment.

## 3. What the platform does

- Reads roles and scores through the go-quicbaas SDK.
- Shows them to administrators and operators.
- Takes its own decisions on them: which gateways it announces from, what search
  shows, what the enrolment and access gates admit (§4).

## 4. Posture

Posture is evidence beside attestation: attestation says what booted, a posture
scan says what is wrong with it now.

- **Evidence.** A scanner produces a signed result for one target at one time:
  findings, the scanner's identity and measurement, the rule-set version.
  Results use open formats (CycloneDX or SPDX for inventory, VEX for
  exploitability, an in-toto statement as the signed wrapper), so third-party
  scanners use the same intake.
- **Posture score.** Results plus attestation verdicts give a posture score per
  device, per cell and per operator, from a governed rule set.
- **Enrolment gate.** A tenant policy may require a scan with a minimum
  posture score before a device's enrolment completes.
- **Access gate.** Overlay and VPN access, admitted today on the attestation
  verdict, may require a posture score with a maximum age.
- **Publication.** A cell's and an operator's posture score, the rule-set
  version and the scan dates go into a signed platform manifest a tenant may
  share; its digest is logged. Findings stay private to the tenant.
- **Ownership.** The scanner is go-vulnscan; the scoring platform is
  trusted-posture. Intake and appraisal fit go-xkms's verifier-appraisal seam;
  the gates and the manifest are the platform's. Their seam rows are drafted
  in trusted-posture and go-xkms; findings are private to the tenant.
