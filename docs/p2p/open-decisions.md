# P2P network — Open decisions

> **Status: NORMATIVE** · Scope: decisions the peer-to-peer plan waits on · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Each entry is an open question and a recommendation. A recommendation is not a decision; nothing that depends on an entry is built until it is answered. An answered entry is removed and its answer written into the page it affects.

---

| # | Decision | Affects | Recommendation |
|---|---|---|---|
| D5 | Stage 1 confidentiality of hosted cells. Hosting another party's workloads requires confidential hardware from the first day it is offered, with no weaker interim ([roles-and-score.md](roles-and-score.md) §1). Remaining: whether hosted cells take the same gate at stage 1 | Stage 1 | Move confidential-VM attestation to a stage 1 gate for hosted cells too; if the hardware is late, launch stage 1 as Hybrid only. Do not launch with a weaker promise |
| D7 | First content of the qualifying-hardware list per role. Settled: a class is a value from go-xkms's registry of evidence formats, and the cell-host and workload-host roles require a confidential class ([admission.md](admission.md) §4) | `network-admission`, stage 1 | A discrete or firmware TPM 2.0 with a vendor endorsement chain for admission; a confidential-VM class for cell hosts and workload hosts; a virtual TPM only inside an appraised confidential VM; a secure-world class for HSM-appliance custody only |
| D10 | Who holds governance seats after the company. Why an operator hosts is answered: paid hosting settled outside the network, evidenced by usage records ([contract.md](contract.md) §13); the network carries no coin or payment | Stages 2 and 3 | Commit to stages 0 and 1 only; plan stages 2 and 3 once this has an answer |
| D15 | Acceptable use, takedown, law-enforcement requests, sanctions screening, operator and consumer terms and liability, export rules, erasure against an append-only log; a provider hosts workloads it cannot inspect | Stage 1, log entry formats | Design log entries so nothing personal is recoverable once a tenant's key is destroyed; make no hosting offer before the terms exist |
