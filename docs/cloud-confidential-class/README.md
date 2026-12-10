# Confidential classes on cloud backends

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

How a request for a confidential class becomes a provider instance. The class is a value from go-xkms's registry of evidence formats; appraisal is go-xkms's. The table of class by provider, with the instance families, regions, firmware owner and register class, is kept in this folder and confirmed against provider documentation.

## Acceptance

An instance request names a confidential class; each cloud backend maps the class to the provider's instance families and launch options and refuses, before any call that bills, a size, region or image that cannot provide it; the descriptor lists the classes each backend offers (SEV-SNP on AWS, GCP and Azure; TDX on GCP and Azure). Each backend states per class the firmware owner (`provider:<name>`) and the register class available (a provider paravisor's vTPM, or report-bound); a provider's host vTPM is never the launch register of a confidential node. The instance's evidence is produced in the guest and appraised by go-xkms; the backend's control-plane identity calls are recorded as corroboration only and never satisfy a policy that asks for a confidential class; a quote from a provider's virtual TPM is reported with the register class and boundary go-xkms appraised for it. Acceptances: fixture (recorded evidence of each class from each provider that offers it appraises with the expected register class and firmware owner, and a request for a class that a size, region or image cannot provide is refused on the fake seam before any call that bills); cloud (an instance of each class on each provider that offers it boots, appraises and is released a key, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
