# In-guest virtual TPM

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Where a confidential guest's ephemeral TPM lives and what endorses it, once its host support is upstream. Builds on go-quicbaas `measurement-register` and go-xkms `confidential-vm-appraisal`; the host's software TPM (`vtpm`) is the measured-boot tier only, and a confidential node without it uses the `report-bound` class.

## Acceptance

A confidential guest's TPM is inside the guest's protected memory and outside the hypervisor. Two virtual TPM register classes are supported and named in the evidence: an SVSM vTPM at the most privileged guest level, launched from one measured image holding the SVSM and the guest firmware; and a provider paravisor's vTPM on a cloud that supplies one. The vTPM is ephemeral: it is manufactured at each boot, its keys are endorsed only by the hardware report that binds them (go-xkms `confidential-vm-appraisal`), no certificate authority of the platform endorses it, and nothing durable is sealed to it: durable secrets are released on evidence (go-xkms `attested-key-release`). A host software TPM, a host-issued endorsement and a host-driven quote are each refused for a confidential class with a typed error. A confidential node does not need this row: its launch measurements are bound to the hardware report by the `report-bound` register class of go-quicbaas `measurement-register`. Seam: the SVSM class is delivered when the host kernel and virtual machine monitor support for guest privilege levels is upstream; no patched host kernel or monitor is carried. Acceptances: fixture (recorded SVSM service attestation and quote appraise; a quote whose key the report does not bind is refused); hardware (a guest launched with the SVSM class on a host whose upstream kernel and virtual machine monitor support guest privilege levels boots, quotes and is released a key).
