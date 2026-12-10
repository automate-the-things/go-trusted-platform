# Host and guest linkage

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

What a guest's manifest says about the host under it: appraised under a measured-boot guest, declared under a confidential guest.

## Acceptance

For a guest on a host the platform runs, the guest's manifest carries the host's hardware, firmware, boot and os layers. Under a measured-boot guest the host is in the trusted base: its layers come from the host's own appraised evidence and a policy may require them. Under a confidential guest the host is outside the trusted base: its layers are shown as declared by the host's operator and never raise the guest's standing. Where the host is not the platform's, the layers read `not-available` and the trust-boundary statement says the host is not visible. Acceptance: a measured-boot guest's manifest carries its host's appraised layers and a policy that requires them refuses the guest on an unappraised host; a confidential guest's manifest shows the same host's layers as declared and its appraisal result is unchanged by them.
