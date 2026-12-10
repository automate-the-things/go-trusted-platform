# Boot chain collection

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Gathering what the hardware and kernel recorded since power-on. Interpretation is the Verifier's (go-xkms `boot-evidence`, `ima-evidence`).

## Acceptance

The event-log, quote, Secure Boot variable and IMA readers the platform already has are wired into one collector; it collects on every node, without interpreting it, the firmware's TCG event log from its first entry, the IMA measurement list, the Secure Boot variables as measured, and quotes over the registers they replay to, and hands them to the Verifier through the go-quicbaas SDK at join, on a governed interval, and at once when the IMA list grows by an entry outside the last appraised set. A node that cannot produce its event log is reported with the firmware and boot layers as `not-available`, never with defaults. The collector interprets nothing: the IMA parser and appraiser and the signature-list parser move to go-xkms (`ima-evidence`, `boot-evidence`). Acceptance: on a node with a TPM, which may be a virtual machine with a software TPM, the collected event log, IMA list and Secure Boot variables replay to the collected quote in the go-xkms Verifier, and an import-graph test finds no event-log, IMA-list or signature-list parser in this repository.
