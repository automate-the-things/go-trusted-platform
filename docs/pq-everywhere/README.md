# pq-everywhere

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Every cryptographic choice an identifier from the allowed set, post-quantum and hybrid included.

## Acceptance

Every key the platform generates is a go-xkms key in a configured backend, never a local stdlib key (local CA issuer, NTS, self-signed QUIC, Secure Boot provisioning keys where the firmware accepts the class, BMC certificates, daemon identity), with key type and signature algorithm from the cryptographic agility contract; layer encryption and DEK wrapping go through go-xkms `image-key-wrap` and the local AES-GCM package is removed; module-signing CMS digests follow the key; vTPM SRK and IAK templates are configuration (RSA-2048 or ECC P-256/P-384, as the TPM profile allows); IPsec proposals are configuration with hybrid ML-KEM first (a FIPS build offers the approved hybrid where strongSwan's FIPS provider has one, else classical with the warning in the manifest); admin-claim proofs accept any allowed algorithm; quicagent and every own-service TLS endpoint use the contract's groups (hybrid first) and TLS 1.3 only. Acceptance: with "post-quantum required for signatures", provisioning issues NTS, daemon and node certificates in ML-DSA or hybrid from backend keys and no private key is written as PEM; a quicagent handshake negotiates X25519MLKEM768 (SecP256r1MLKEM768 in FIPS); no TLS 1.2 floor remains outside the BMC-facing list.
