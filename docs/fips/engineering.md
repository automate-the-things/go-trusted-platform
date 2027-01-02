# FIPS Mode — Engineering

> **Status: NORMATIVE** · Scope: the `fips` build tag, `GODEBUG=fips140=only`, `pkg/fips/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Selecting a FIPS build

| Step | Where |
|---|---|
| `WITH_FIPS ?= 0`: the switch, off by default | `Makefile` |
| `WITH_FIPS=1` **appends** `fips` to `BUILD_TAGS` | `Makefile` |
| `FIPS_MODULE ?= v1.26.0`: the Go Cryptographic Module version. `WITH_FIPS=1` exports it as `GOFIPS140`; a build without `WITH_FIPS=1` does not. `make -s print-fips-module` prints it | `Makefile` |
| `make -s print-build-tags` prints the assembled tag list for callers that run `go` directly | `Makefile`, `print-build-tags` |
| `make test-fips` builds `./...` and then runs `make test`, both with `GOFIPS140=$(FIPS_MODULE) GODEBUG=fips140=only` and `WITH_FIPS=1`. `make test-fips FIPS_MODULE=latest` runs it on the module source of the installed Go release instead. When `make test` fails, the verdict is `scripts/foreignfailures -job fips` against `$(FIPS_FOREIGN_BASELINE)` ([the FIPS baseline](../test/integration.md#the-fips-baseline)). `SHARD` and `SHARDS` split the package list | `Makefile`, `test-fips` |
| `make test-fips-touched BASE=<ref> TIP=<ref>` runs the unit tests of the packages the range touches, and of their direct importers, with the same tags, environment and baseline verdict | `Makefile`, `test-fips-touched` |

Never pass `BUILD_TAGS="... fips"` on the command line. A command-line variable
replaces the Makefile's `+=` chain, so the build loses every codec and
its tests fail with `no codec available for encoding`, which is not a FIPS
finding. The `go build` step of `test-fips` therefore gets its tags from
`print-build-tags WITH_FIPS=1`.

`GOFIPS140=v1.26.0` links that version of the Go Cryptographic Module into the
binary: Built on the Go Cryptographic Module v1.26.0, NIST certificate 5581,
run in its approved mode. Go resolves the version to its source snapshot, so
`go version -m` records `GOFIPS140=v1.26.0-<hash>`. The pin is an exact version,
never an alias such as `latest`, `certified` or `inprocess`, whose meaning
changes with the Go release. Go refuses `GOFIPS140` together with the `purego`
tag, which no `BUILD_TAGS` holds.

A `go` command run directly with the tags of `print-build-tags WITH_FIPS=1`
does not inherit the pin: set `GOFIPS140="$(make -s print-fips-module)"` too.

`scripts/release-assets.sh check` refuses a release binary that records a
module or the `fips` tag, because every release asset is a standard binary.
`scripts/release-assets.sh fips-module <standard|fips> <file>` applies the check
to saved `go version -m` output; for `fips` it requires the pinned version, with
or without its hash.

`GODEBUG=fips140=only` makes that module refuse non-approved algorithms at run
time. `test-fips` uses `only`, not `on`, which still permits them.

## 2. Implementations the `fips` tag selects

Each row is a `//go:build fips` file with a `//go:build !fips` sibling. The FIPS
side is the only one linked into a tagged build.

| Package | FIPS file | What the FIPS build does | Default sibling |
|---|---|---|---|
| `pkg/attestation/workload` | `hash_sha1_fips.go` | `newSHA1` returns nil, so no SHA-1 PCR bank is computed. The bank can still be described | `hash_sha1.go` |
| `pkg/bmc` | `rmcp_algorithms_fips.go` | RMCP+ offers only HMAC-SHA256 / HMAC-SHA256-128. A controller that negotiates anything else gets `ErrFIPSAlgorithmNotApproved` (`rmcpValidateNegotiated`). MD5 and SHA-1 are not imported | `rmcp_algorithms.go` |
| `pkg/cli/commands/vpn` | `client_planes_fips.go` | The client has no kernel data plane (no WireGuard); MASQUE remains | `client_planes.go` |
| `pkg/ima` | `hash_sha1_fips.go` | `newSHA1` returns `ErrFIPSHashNotApproved`. An event labelled sha1/md5, or carrying a 20-byte template hash, is never reported as verified (`assertApprovedMeasurement`) | `hash_sha1.go` |
| `pkg/initrd` | `nbd_overlay_fips.go`, `nbd_overlay_tunnel_fips.go` | The WireGuard overlay of a `diskless-nbd` node is not available: `AttachNBDOverlay` returns `ErrNBDOverlayUnavailable` | `nbd_overlay_nofips.go`, `nbd_overlay_tunnel.go` |
| `pkg/iso` | `apk_checksum_fips.go` | The `APKINDEX` `Q1` checksum is SHA-1, so offline APK prefetch fails closed with `ErrFIPSAPKChecksumUnavailable` and the whole index is abandoned | `apk_checksum.go` |
| `pkg/sdn/bgp` | `auth_fips.go` | TCP-MD5 session auth is refused at validation with `ErrAuthTypeUnavailableInFIPS` | `auth_nofips.go` |
| `pkg/sdn/gateway/commands` | `service_vpn_planes_fips.go` | The gateway service builds no VPN data plane and logs a warning (`vpnDataPlanes`); it has no hub key and no hub listeners | `service_vpn_planes.go` |
| `pkg/sdn/gateway/services/vpn` | `dataplane_fips.go` | MASQUE only. A `wireguard` data plane is not a known kind, so `Config.Validate` returns `ErrInvalidConfig` | `dataplane_wireguard.go` |
| `pkg/sdn/ipsec` | `proposals_fips.go` | IKE `aes256gcm16-prfsha384-ecp384`, ESP `aes256gcm16-ecp384-esn`, without the default build's hybrid `ke1_mlkem768` | `proposals_nofips.go` |
| `pkg/sdn/tunnel` | `wireguard_fips.go` | The `wireguard` transport is refused with `ErrTransportUnavailable` by `ValidateTransport` and by create/rekey | `wireguard.go`, `wireguard_client.go`, `wireguard_hub.go` |
| `pkg/secureboot` | `ski_fips.go` | The Subject Key Identifier is SHA-256 truncated to 20 bytes (RFC 5280 §4.2.1.2). The default build uses SHA-1 | `ski.go` |
| `pkg/vpn/agent` | — | `dataplane_wireguard.go` is `!fips` only; the FIPS agent has no WireGuard plane | `dataplane_wireguard.go` |

## 3. Runtime checks keyed on `fips140.Enabled()`

These files are **untagged**. A binary built without the tag can still be run
under `fips140=only`, and Go's module then panics on the unapproved call. Each
refusal below comes earlier, with a typed error.

| Check | Where | Refusal |
|---|---|---|
| IPMI password or KG key under 14 bytes (112 bits) | `rmcpValidateSessionSecret`, `minFIPSHMACKeyBytes` (`pkg/bmc/rmcp_fips_keys.go`) | `ErrFIPSKeyTooShort` at session open; Redfish is unaffected ([bmc engineering](../bmc/engineering.md)) |
| DNSSEC `nsec-mode: nsec3` | `DNSSECConfig.Validate`, `validateForMode` (`pkg/dns/config.go`) | `ErrFIPSNSEC3Unsupported` before the server starts; NSEC is accepted ([dns engineering](../dns/engineering.md)) |
| Passphrase change of a LUKS2 keyslot whose KDF or PBKDF2 hash is not approved, or cannot be read | `checkLUKSRotationKDF` (`pkg/app/backends/luks_fips.go`), called when the keyslot policy is active (`KeyslotPolicyActive`, §4) | `ErrLUKSRotationKDFNotApproved`; a passphrase change keeps the slot's KDF, so it would write another such keyslot |
| AES-GCM with a caller-supplied nonce | `AESGCM.Seal` (`pkg/crypto/aesgcm/aesgcm.go`), `encryptContent` (`pkg/registry/encryption.go`), whose blob `encryptedLayerEnvelope` stores (`pkg/registry/encryption_envelope.go`), `LocalKMSClient.Encrypt` (`pkg/registry/local_kms.go`) | Not a refusal. These paths use random-nonce GCM so they run under `fips140=only` |

## 4. `pkg/fips`: the kernel indicator and the keyslot policy

`pkg/fips` reads `/proc/sys/crypto/fips_enabled` through a package variable
that nothing outside the package sets (tests replace it) and the environment
cannot override (`fipsIndicatorPath` in `detect.go`). `IsEnabled` reports that
indicator alone. The LUKS2 keyslot policy is active when `IsEnabled()` or
`crypto/fips140.Enabled()` is true (`KeyslotPolicyActive`); "active" in the
table below means that.

| Symbol | Contract |
|---|---|
| `DetectActivation() (bool, error)` | absent → `false`; `1` → `true`; `0` → `false`; other content → `ErrFIPSIndicatorMalformed`; read error → `ErrFIPSIndicatorUnreadable` |
| `IsEnabled() bool` | The kernel indicator alone. Fails **closed**: any detection error reports active |
| `KeyslotPolicyActive() bool` | `IsEnabled()`, or the Go module runs in FIPS 140-3 mode (`GODEBUG=fips140=on` or `only`) |
| `GetKDF()`, `GetHash()` | `pbkdf2` when active, else `argon2id`; hash is always `sha256` |
| `ValidateKDFForMode(kdf, active)` | `pbkdf2`, `pbkdf2-sha256/384/512` always pass. When active, `pbkdf2-sha1`, `argon2id` and `argon2i` give `ErrKDFNotApproved`. An unknown name gives `ErrUnknownKDF` in either mode |
| `ValidateHashForMode(hash, active)` | `sha1` gives `ErrHashNotApproved` when active. An unknown name gives `ErrUnknownHash` |
| `ResolveKeyslotPolicy(kdf, hash *string)` | When active, fills an empty KDF with `pbkdf2` and an empty hash with the PRF, then validates |
| `ResolveFormatKeyslotPolicy(kdf, hash *string)` | The format variant. Translates hash-qualified KDF aliases; `ErrQualifiedKDFHashConflict`; `ErrHashUnsupportedByLUKS` (the LUKS AF splitter takes only sha256/sha512) |
| `ValidateLUKSFormatDigest(hash)` | The sha256/sha512 limit, in every mode |
| `Installer`, `RegisterInstaller`, `NewInstaller` | The OS-level FIPS installer registry. `ErrUnsupportedOS` when no installer is registered for the OS |

The policy is in `detect.go`, the installer registry in `interface.go`. The error types are in `algorithm_errors.go` and `errors.go`.

Every LUKS2 keyslot write goes through this policy:

- `applyFIPSKeyslotPolicy`, `applyFIPSFormatPolicy` (`pkg/storage/luks/fips_policy.go`)
- `fipsAddKeyOptions`, `fipsRecoveryKeyPolicy` (`pkg/app/backends/luks_fips.go`)
- FIDO2 enrollment at install (`pkg/installer/fido2_enroll.go`)
- the initrd strategies, which call `GetKDF`/`GetHash`: `install.go`, `strategy_fido2.go`, `strategy_tpm_pcr.go` and `strategy_tpm_nopcr.go` in `pkg/initrd`

`TestEveryLUKSKeyslotCallAppliesFIPSPolicy`
(`pkg/arch/luks_keyslot_policy_test.go`) fails `make test` if a keyslot call
skips the policy.

The installer's format path ORs the indicator with its own `--fips`:
`fipsActive := config.FIPS || fips.IsEnabled()`
(`resolveLUKSAlgorithms` in `pkg/installer/luks_algorithms.go`). Under that flag:

- an Argon2 KDF becomes PBKDF2;
- `pbkdf2-sha1` is refused;
- a SHA-1 hash is refused.

The policy governs writing a keyslot, which includes changing its passphrase
(§3). The policy does not refuse to
open an existing Argon2 keyslot; go-luks2 does, while the Go module is in FIPS
140-3 mode
([luks engineering](../luks/engineering.md)).

## 5. The FIPS OS image

| Piece | Where |
|---|---|
| `os.fips` (installer YAML) copies to `Disk.Encryption.FIPS` | `OSConfig.FIPS` (`pkg/installer/types.go`); `NewInstaller` (`pkg/installer/installer.go`) |
| The `fips` and `production-hs` profiles set it | `pkg/installer/profiles/fips.yaml`, `production-hs.yaml` |
| Alpine FIPS installer, registered as `alpine` | `NewFIPSInstaller` (`pkg/installer/alpine/fips.go`) |
| Phase 1, before the UKI: install `vmlinuz-fips` and its modules from `/media/cdrom/fips-artifacts/` | `InstallKernel` (`pkg/installer/alpine/fips.go`) |
| The UKI uses `/boot/vmlinuz-fips`; `fips=1` is appended to the command line | `pkg/installer/installer.go` |
| Phase 2, after signing: the OpenSSL FIPS provider, `openssl fipsinstall`, and an `openssl.cnf` with `default_properties = fips=yes` | `ConfigureOpenSSL` (`pkg/installer/alpine/fips.go`) |
| `fips.so`, `fipsmodule.cnf` and `fips_sect` are checked present | `Verify` (`pkg/installer/alpine/fips.go`) |
| ISO: x86_64 only (`FIPSUnsupportedArchitectureError`); builder containers `fips-kernel-builder` and `openssl-fips-provider-builder`; name suffix `-fips` | `pkg/iso/types.go` |
| ISO: artifacts copied and `fips=1` set. The installer configuration file the ISO carries gets `os.fips: true`; when the installer has no configuration file it runs with `--fips`; no stock kernel or `gatewayd` packages are prefetched | `CopyFIPSArtifacts` and `pkg/iso/customize.go`; `pkg/iso/prefetch.go` |

The kernel and provider builders are `build/docker/fips-kernel-builder/` and
`build/docker/openssl-fips-provider/`.

## 6. Tests and CI

- **Test-only tagged files** pin both sides of each pair. Examples:
  - `TestNewServer_FIPSRefusesCurve25519` (`pkg/api/noise/server_fips_test.go`): a FIPS build refuses the Curve25519 listener key with `ErrKeyGenerationFailed`;
  - `pkg/dns/dnssec_nsec3_test.go` (`!fips`);
  - `pkg/bmc/rmcp_known_vectors_test.go` and `rmcp_legacy_algorithms_test.go` (`!fips`);
  - `pkg/sdn/gateway/tunnels_fips_test.go`.
- **Untagged runtime-check tests**: `TestDNSSECConfigValidateForMode` and `TestNewDNSSECService_RefusesNSEC3UnderFIPS` (`pkg/dns/config_fips_test.go`) cover the NSEC3 refusal.
- **The `fips` job of `.github/workflows/ci.yml`** runs `make test-fips` in four shards on every event except a pull request and a push to `main` that changes documentation only.
  - It is in `ci-gate`'s `needs`: a failed shard fails the gate. On a pull request its skip passes, so a pull request's own run does not show a FIPS regression.
  - `pkg/arch/citiers_test.go` fails `make test` if the job leaves the gate, if a job outside this tier needs it, or if its `if:` changes.
- **`Nightly / FIPS`** is the `fips` job of `.github/workflows/nightly.yml`. It runs the same target in four shards on the nightly schedule and on `workflow_dispatch`, and publishes a status that is not a merge gate.
- A panic under `fips140=only` aborts the whole test binary, so a failure count is a lower bound.
- Both jobs inherit the target's foreign-failure verdict: a listed panic of `.github/foreign-failures-fips.tsv` does not fail them ([the FIPS baseline](../test/integration.md#the-fips-baseline)).

## 7. Planned

- **Planned:** PBKDF2-HMAC-SHA256 password hashing under FIPS activation. `pkg/crypto/argon2` is Argon2id in every mode.
- **Planned:** an approved P-256 suite for the Noise bootstrap listener. A FIPS build refuses the only suite it has.
- **Planned:** setting `GODEBUG=fips140=only` automatically from the kernel indicator.
