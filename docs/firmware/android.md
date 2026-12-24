# Android and GrapheneOS

> **Status: NORMATIVE** · Scope: planned Android support, GrapheneOS first; not implemented · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

This is a design statement for the `android-ota` row of
[docs/SPEC.md](../SPEC.md). No code in this repository implements any of it:
there is no Android package, no `platformctl` command and no configuration key.

## Design

- **First target.** GrapheneOS on the Pixel devices GrapheneOS supports. Other
  Android distributions come after it.
- **Verified boot.** The device enforces Android Verified Boot 2.0 (AVB): the
  locked bootloader checks the signed `vbmeta` image, and `vbmeta` covers the
  other partitions. AVB's rollback index refuses an older image.
- **Keys.** The platform signs images with a key that go-xkms holds. The private
  key does not leave the KMS.
- **Updates.** An update is written to the inactive A/B slot, checked, and made
  active on the next boot. A slot that does not boot falls back to the other one.
- **Attestation.** The device proves its state with Android hardware key
  attestation. The platform checks the certificate chain and the verified-boot
  state in it.

## References

- [Android Verified Boot](https://source.android.com/docs/security/features/verifiedboot)
- [A/B system updates](https://source.android.com/docs/core/ota/ab)
- [Key and ID attestation](https://source.android.com/docs/security/features/keystore/attestation)
- [GrapheneOS](https://grapheneos.org/)
