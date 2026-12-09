# P2P network — Open decisions

> **Status: NORMATIVE** · Scope: decisions the peer-to-peer plan waits on · Last verified: 2026-12-09
> Conflicts with this document are defects. Fix them here first.
> Each entry is a question for the owner and a recommendation. A recommendation is not a decision; nothing that depends on an entry is built until it is answered. An answered entry is removed and its answer written into the page it affects.

---

| # | Decision | Affects | Recommendation |
|---|---|---|---|
| D1 | Network model: does a cell's replica set span several operators' clusters, or live in one hosting cluster whose nodes belong to several operators? | `p2p-mode`, placement, activation | One hosting cluster of many operators for stages 0 to 2, many such clusters joined by the directory and the log. go-qrdb's network-model page must prove it: what each member learns from shared system records, and how one slow or hostile member is kept from blocking the cluster |
| D2 | The SPEC boundary "never builds the P2P network beyond design", the `dht` row and the new rows | Every platform row | Rename `dht` to match this folder, add the rows in [ownership.md](ownership.md) §3 as `future` (removal row `planned`), and narrow the boundary to the parts the platform never builds, once step A is done |
| D3 | When the old-design code goes, including the gateway reputation gate | `p2p-legacy-removal` | Now, as step B: nothing runs it, it holds back the QUIC library, and the gate controls nothing |
| D4 | What the network CA issues to a Hybrid deployment | `hybrid-mode` | Network-facing identities only (admission certificate, record signing keys); no cross-signing of the deployment's own go-xkms CA |
| D5 | Stage 1 confidentiality: hosted cells at stage 1 sit on company machines without confidential-VM attestation, which is a stage 2 gate | Stage 1 | Move confidential-VM attestation to a stage 1 gate for hosted cells; if the hardware is late, launch stage 1 as Hybrid only. Do not launch with a weaker promise |
| D6 | The device identifier on the public log | `device-claims` | A digest of the endorsement public key keyed by the tenant's claim key, never a serial or MAC. Node uniqueness uses a network-scoped digest now and Direct Anonymous Attestation once the hardware is confirmed |
| D7 | First content of the qualifying-hardware list for node admission | `network-admission`, stage 1 | Discrete or firmware TPM 2.0 with a vendor endorsement chain, and SEV-SNP or TDX confidential VMs; virtual TPMs only inside an appraised confidential VM |
| D8 | Where the score function and the search index live | `roles-and-score`, `network-search` | The score with the log in go-xkms, the index with the registry in go-quicbaas; decisions and presentation in the platform |
| D9 | Whether microcontroller-class devices verify signed configuration and commands | `signed-configuration`, `command-signatures`, trusted-firmware | Yes, with classical signatures; post-quantum on those devices later |
| D10 | Why an operator hosts with no coin, and who holds governance seats after the company | Stages 2 and 3 | Commit to stages 0 and 1 only; plan stages 2 and 3 once this has an answer |
| D11 | Whether operators ever announce the company's anycast prefix | Stage 3, `anycast-ingress` | Out of committed scope until a routing-registry and legal review |
| D12 | Whether stage 1 requires platform version 1 | Stage 1 | Yes; the contract freezes at that release |
| D13 | Governance operations: the genesis ceremony, custody of the first keys, an emergency retirement of a compromised measurement, recovery of the trust log and the governance key set | Stage 0, stage 1 | Designed in go-xkms's governance page before stage 0, with emergency retirement as a vote that takes effect at once |
| D14 | A signing command in the trusted application, against the trusted-firmware SPEC that says it performs no key operations | TrustZone custody | Allow it as a trusted-firmware SPEC change, serving go-xkms only |
| D15 | Acceptable use, takedown, law-enforcement requests, sanctions screening, operator terms and liability, export rules, erasure against an append-only log | Stage 1, log entry formats | Route to Legal now; design log entries so nothing personal is recoverable once a tenant's key is destroyed |
| D16 | First values of the governed limits and the stage criteria: accounts per address and per authenticator, records and quotas per identity, record size and lifetimes, claim expiry, command expiry, withdraw hysteresis and grace window, soak lengths, service-level targets | Stages 0 and 1 | Set them in each owning project's engineering page from the stage 0 load tests, then vote them onto the governed list |
| D17 | Carried items: go-frost depending on go-enclave for memory; the seam rows for go-vulnscan and trusted-posture, who may scan a tenant's devices and what a hosting operator sees; adopting [contract.md](contract.md) as a handbook convention | go-frost rows, posture rows, every project | Yes to go-enclave; posture seam rows drafted in trusted-posture and go-xkms with findings private to the tenant; adopt the contract as a handbook convention |
