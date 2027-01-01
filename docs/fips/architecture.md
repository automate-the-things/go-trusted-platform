# FIPS Mode — Architecture

> **Status: NORMATIVE** · Scope: the `fips` build tag, `GODEBUG=fips140=only`, `pkg/fips/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The problem

FIPS 140-3 permits only approved algorithms. Several protocols the platform
speaks have **no** approved form: WireGuard (Curve25519, ChaCha20-Poly1305,
BLAKE2s), DNSSEC NSEC3 (SHA-1 only, RFC 5155), IPMI RMCP+ with MD5/SHA-1, BGP
TCP-MD5, and the Alpine `APKINDEX` checksum (SHA-1). A FIPS deployment must
refuse each of these with an error that names the mode as the cause. It must not
crash, and it must not quietly fall back to an unapproved algorithm.

## 2. The shape: three independent switches

FIPS mode is not one setting. There are three switches, each read by different
code:

| Switch | When it acts | What it does | Read by |
|---|---|---|---|
| `fips` build tag (`make WITH_FIPS=1`) | compile time | Swaps in the FIPS implementation file; the MD5, SHA-1 and WireGuard code of the packages that have one is left out | every `//go:build fips` file ([engineering.md §2](engineering.md)) |
| `GODEBUG=fips140=only` (binary built with `GOFIPS140=v1.26.0`, which `WITH_FIPS=1` sets) | process start | Go's cryptographic module refuses non-approved algorithms, often by panicking; platform code checks `crypto/fips140.Enabled()` so that it refuses first, with a typed error. It also turns on the LUKS2 keyslot policy, as `fips140=on` does | `rmcpValidateSessionSecret` (`pkg/bmc/rmcp_fips_keys.go`), `DNSSECConfig.Validate` (`pkg/dns/config.go`) and `KeyslotPolicyActive` (`pkg/fips/detect.go`) |
| Kernel indicator `/proc/sys/crypto/fips_enabled` | each call | Turns on the LUKS2 keyslot policy: new keyslots use PBKDF2, and Argon2 and SHA-1 are refused | `DetectActivation`, `IsEnabled` and `KeyslotPolicyActive` (`pkg/fips/detect.go`). The installer applies the same restriction when it is given `--fips` (`resolveLUKSAlgorithms` in `pkg/installer/luks_algorithms.go`) |

How they relate:

- **The switches are not linked.** Nothing sets `GODEBUG=fips140=only` from the
  kernel indicator. No init script, unit or Go code sets `GODEBUG`. One
  policy reads both: `KeyslotPolicyActive` is true when the kernel indicator is
  set or `fips140.Enabled()` is true, because the Go module refuses Argon2 under
  `only` whatever the kernel says. Every place that formats a LUKS2 volume or
  adds a keyslot follows it: the daemon, `pkg/storage/luks`, the initrd and the
  installer. When it is active an unset KDF becomes PBKDF2, and an explicit KDF
  or hash that is not approved is refused with a typed error; the installer
  alone replaces a configured Argon2 KDF with PBKDF2. Changing the
  passphrase of an existing keyslot through the daemon is refused when the
  policy is active and the slot's KDF or hash is not approved
  (`checkLUKSRotationKDF`). The policy does not govern
  opening a keyslot, but go-luks2 cannot open an Argon2 one while the Go module
  is in FIPS 140-3 mode.
- **Only the FIPS tests build with the tag** (`make test-fips`,
  `make test-fips-touched`). Release binaries carry neither the
  `fips` tag nor `GOFIPS140`, and `scripts/release-assets.sh check` refuses one
  that does.
- A FIPS OS image is a separate path (§4). It boots a FIPS kernel with
  `fips=1`, which turns on the kernel indicator. It does not turn on the Go
  module.

**Planned:** activating `fips140=only` automatically when the kernel indicator
is on. Until it is built, an operator sets `GODEBUG` by hand
([user.md](user.md)).

## 3. Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| Gate every check on the build tag | A binary built without the tag can still run under `fips140=only`. A tag-only check would then let `crypto/hmac` or `crypto/sha1` panic mid-handshake. Checks on a Go runtime refusal therefore read `fips140.Enabled()` (`rmcpValidateSessionSecret`, `DNSSECConfig.Validate`) |
| `make BUILD_TAGS="... fips"` | A command-line `BUILD_TAGS` replaces the Makefile's whole tag list. The run then tests a build with no codecs, raft or frost, and the resulting codec errors look like FIPS findings |
| `GODEBUG=fips140=on` in the test job | `on` loads the module but still permits non-approved algorithms, so the suite would pass while a regulated path used prohibited cryptography |
| Silently rewrite every unapproved LUKS choice | Only the documented case is substituted: an Argon2 KDF becomes PBKDF2. An explicit `pbkdf2-sha1` or SHA-1 hash is refused with a typed error, because `--fips` never promised to rewrite them (`resolveLUKSAlgorithms` in `pkg/installer/luks_algorithms.go`) |
| Treat an unreadable kernel indicator as "not FIPS" | That fails open. `IsEnabled` assumes activation on any read error (`pkg/fips/detect.go`) |

## 4. Boundaries

- **`pkg/fips/`** owns two things:
  - the kernel-indicator policy: detection, KDF and hash rules for LUKS2 keyslots;
  - the registry for the OS-level FIPS installer (`pkg/fips/interface.go`).

  It owns no cryptography.
- **Each feature owns its own refusal**, in its own package (BMC, DNS, BGP,
  tunnel, VPN, initrd, IMA, ISO, Secure Boot, attestation). [engineering.md](engineering.md)
  lists every one.
- **The upstream stack owns the cryptography.** That is Go's module and the
  go-xkms primitives reached through the go-quicbaas SDK re-exports.
  - What a FIPS build says of itself is one sentence: Built on the Go
    Cryptographic Module v1.26.0, NIST certificate 5581, run in its approved
    mode.
  - The Noise bootstrap listener refuses to start in a FIPS build because the
    upstream key generation refuses Curve25519. The platform adds no check of
    its own (`TestNewServer_FIPSRefusesCurve25519` in
    `pkg/api/noise/server_fips_test.go`).
- **The FIPS OS image** is built by the installer and ISO builder:
  - a FIPS kernel and the OpenSSL FIPS provider, from builder containers;
  - `fips=1` on the kernel command line;
  - installer code in `pkg/installer/alpine/fips.go` and `pkg/installer/installer.go`.

  It changes the kernel indicator, not the Go binaries.

## 5. Trust boundaries

- The indicator path is a package variable that nothing outside the package
  sets (tests replace it), and it is not overridable from the environment
  (`fipsIndicatorPath` in `pkg/fips/detect.go`). A hostile environment cannot switch the keyslot
  policy off.
- An indicator that is unreadable, or holds anything other than `0` or `1`,
  produces a typed error from `DetectActivation`. `IsEnabled` treats that as
  active.

## 6. What FIPS mode does not do

- It does not certify anything. It selects and enforces approved algorithms.
- It offers no approved substitute for a protocol that has none: WireGuard,
  NSEC3, BGP TCP-MD5, APK `Q1` checksums. Each of these is refused.
- It builds no FIPS ISO for aarch64 (`FIPSUnsupportedArchitectureError` in
  `pkg/iso/types.go`).
- It does not yet hash passwords with PBKDF2 under FIPS activation.
  `pkg/crypto/argon2` is Argon2id whatever the mode. **Planned.**
- It does not yet offer an approved suite for the Noise bootstrap listener. A
  FIPS build refuses the only suite it has. **Planned.**
- It does not boot a `diskless-nbd` node. That node's root block device runs
  over the WireGuard overlay, which a FIPS build does not link, so the attach is
  refused with `ErrNBDOverlayUnavailable` and no NBD is sent outside the overlay.
