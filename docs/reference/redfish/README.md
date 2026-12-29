# Redfish reference

> **Status: REFERENCE** · Last verified: 2026-12-29
> The Redfish documents the platform takes device statements by, by number and version. A description, not a copy.

| Document | Title | Pinned at | Implemented in |
|---|---|---|---|
| DMTF DSP0268 | Redfish Data Model Specification | 2026.2 | planned, row `device-firmware-inventory`: [docs/plans/3866.md](../../plans/3866.md) |
| Schema `ComponentIntegrity` | The resource by which a management controller lists the devices it can vouch for | 1.5.0 | the same row |
| Schema `Certificate` | The certificate chain a `ComponentIntegrity` answer links to | 1.11.0 | the same row |

DMTF publishes DSP0268 at <https://www.dmtf.org/dsp/DSP0268> and the schemas at <https://redfish.dmtf.org/schemas/v1/>.

What the platform uses of `ComponentIntegrity`: the resources whose `ComponentIntegrityType` is `SPDM`, and their action `SPDMGetSignedMeasurements`. The action takes a nonce of 32 bytes in hexadecimal. Its answer has the signed statement (`SignedMeasurements`), the SPDM version, the hash and signature algorithms and a link to the certificate chain.

The answer with the chain in place of the link is go-xkms's format for a device's statement (row `device-evidence`), and go-xkms pins SPDM itself (DMTF DSP0274).
