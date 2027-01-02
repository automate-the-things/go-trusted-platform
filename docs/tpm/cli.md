# Physical TPM 2.0 — CLI

> **Status: NORMATIVE** · Scope: `platformctl tpm` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The verbs and flags are those `pkg/cli/commands/tpm/` registers. Flags that
> only a command's help text mentions are listed in §6.

---

## 1. Command group

```
platformctl tpm            TPM device identity operations
platformctl tpm idevid     Manage IDevID (Initial Device Identifier) keys
platformctl tpm idevid ldevid
                           Manage LDevID (IEEE 802.1AR) keys
platformctl tpm iak        Manage IAK (Initial Attestation Key) keys
platformctl tpm ek         Endorsement Key operations
platformctl tpm srk        Storage Root Key operations
platformctl tpm nvram      NVRAM operations
platformctl tpm certify    Key certification (TPM2_Certify)
platformctl tpm device     TPM device information
```

Registered at `pkg/cli/commands/root.go` alongside `platformctl vtpm`.

This document is the definition of the `platformctl tpm` surface.

### Global flags

`platformctl` persistent flags (`rootCmd`, `pkg/cli/commands/root.go`). Precedence is
**flag > environment > config file > built-in default**.

| Flag | Short | Default | Environment | Meaning |
|---|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` | Config file |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` | Named context |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` |
| `--server` | | from context | `PLATFORMCTL_SERVER` | Server address |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` | TLS SNI / verification hostname |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` |
| `--verbose` | `-v` | `false` | | Verbose output |
| `--no-color` | | `false` | `NO_COLOR` | Disable colour |

**Which verbs work without a server.** Exactly one: `tpm clear --force`. It
opens the TPM directly through go-xkms, schedules a UEFI PPI clear and reboots
(§3). Every other working verb is a client verb and needs a reachable
`platformd` on the selected transport; `--transport embedded` runs the services
in-process.

**`tpm eventlog --format` is not `--output`.** `--format` selects how the log
bytes are printed (§5); `-o`/`--output` selects the rendering of the surrounding
response. They are independent.

---

## 2. Device and status

| Verb | Flags | Purpose |
|---|---|---|
| `info` | — | Full TPM information report |
| `status` | `--platform-srk-handle` | Provisioning state of the platform-defined objects |
| `device attributes` | — | Manufacturer, model, firmware version |
| `flush` | — | Flush transient contexts (handles `0x80000000`–`0x80FFFFFF`) |

```bash
platformctl tpm info -o json
platformctl tpm status
platformctl tpm device attributes
platformctl tpm flush
```

**`status` is the "is this node ready?" verb.** It reports, per object (EK,
SSRK, PlatformSRK, IAK, IDevID), whether the persistent handle is present and
whether a certificate is installed, plus PCR 23 in the SHA-256 bank and whether
it has been extended. Every row is backed by the SDK call its dedicated verb
uses — `tpm ek certificate`, `tpm srk info --handle`, `tpm iak info`,
`tpm idevid info` — so `status` cannot disagree with them.

```
Manufacturer: IFX
Firmware: 7.85
PCR23 extended: true
PCR23 (sha256): <64 hex digits>

OBJECT         HANDLE         CERTIFICATE                                NOTES
----------------------------------------------------------------------------------------------------
EK             present        present (PEM)
SSRK           present        n/a                                        0x81000001
PlatformSRK    present        n/a                                        0x81000005; handle from daemon config
IAK            present        present (cert lacks verifiedTPMRestricted) 0x81010002; issuer ca01.cp.example.com
IDevID         present        present                                    0x81020000; issuer ca01.cp.example.com
```

How to read a row:

- **`HANDLE`** is `present`, `absent` or `error`. `absent` is printed **only**
  when the daemon positively reports the object missing (`HasIAK`/`HasIDevID`
  false, or a `NotFound` from the SRK/EK lookup). Any other failure prints
  `error` with `error: <reason>` in `NOTES` — an unreachable daemon never
  looks like an unprovisioned node.
- **`CERTIFICATE`** is `present`, with the format in brackets when it is known
  (`present (PEM)`), or `n/a`. On the IAK row it is annotated
  `present (cert lacks verifiedTPMRestricted)` when the certificate does not
  carry the TCG policy `2.23.133.11.1.3` (tcg-cap-verifiedTPMRestricted). The
  attestation verifier requires that policy on the attestation key, so such a
  node is provisioned but will not pass attestation until the IAK certificate
  is re-issued by a CA that stamps it. The verdict is the verifier's own
  predicate (`vm.CarriesVerifiedTPMRestricted`); it is not evaluated for the
  IDevID, which is not an attestation key.
- **`NOTES`** carries the handle, the certificate issuer CN and
  `verifiedTPMRestricted` when present; the object's role and the remedy (`tpm iak generate` …) when
  absent.
- **`PlatformSRK`** is probed at the handle the daemon reports in its `Info`
  properties (`platform_srk_handle`, from `tpm.platform-srk.srk-handle`); the NOTES
  say `handle from daemon config`. `--platform-srk-handle 0x8100XXXX` overrides
  it (`handle from --platform-srk-handle`). Only against a daemon that does not
  report the property does the CLI fall back to `0x81000002` and say
  `default handle assumed (daemon did not report one); override with
  --platform-srk-handle`.

`-o json` and `-o yaml` print `pcr23_extended` and `objects`, and when known
`device`, `vendor`, `firmware_version`, `manufacturer` and `pcr23_sha256`. Each
object has `name`, `role`, `handle_present` and `cert_present`, and when known
`cert_format`, `error`, `handle`, `issuer`, `cert_policies` (every
certificatePolicies OID), `note`, and on the IAK row `verified_tpm_restricted`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--platform-srk-handle` | uint32 | `0x81000002` | PlatformSRK handle to probe instead of the one the daemon reports |

**`flush` is the fix for `TPM_RC_OBJECT_MEMORY`.** Reach for it when operations
start failing after a long-running session, not as routine hygiene.

---

## 3. Provisioning and clearing

**`provision`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--create-ek` | bool | **`true`** | Create the Endorsement Key |
| `--create-srk` | bool | **`true`** | Create the Storage Root Key |
| `--create-ak` | bool | **`true`** | Create the Attestation Key |
| `--owner-password` | string | `""` | Owner hierarchy password |
| `--endorsement-password` | string | `""` | Endorsement hierarchy password |

The daemon acts on `--owner-password` only. It always creates all three keys;
`--create-*` and `--endorsement-password` are accepted and ignored.

**`clear`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--confirm` | bool | `false` | **Required.** Without it the command prints a warning and exits 0 |
| `--owner-password` | string | `""` | Lockout hierarchy authorization |
| `--force` | bool | `false` | Clear via UEFI PPI on next boot, then reboot immediately |
| `--device` | string | `/dev/tpm0` | TPM device path — **`--force` only** |

```bash
platformctl tpm provision --owner-password "$OWNER_PW"
platformctl tpm clear --confirm
platformctl tpm clear --force --confirm            # reboots the machine
```

**Without `--confirm`, `clear` does nothing and still exits 0.** It prints
`Use --confirm to proceed.` Scripts that check only the exit status will believe
the TPM was cleared.

**`--force` is a different code path, not a stronger flag.** It bypasses the
daemon entirely, opens the TPM at `--device` (default `/dev/tpm0`, *not*
`/dev/tpmrm0`), schedules a Physical Presence Interface clear that firmware
services on the next boot, then writes `b` to `/proc/sysrq-trigger` to reboot
immediately. Use it when the TPM is in DA lockout or its hierarchy auth is
unknown — the two cases where `TPM2_Clear` cannot work. If the auto-reboot
fails it tells you to reboot manually; the clear is already scheduled either way.

`TPM2_Clear` is TPM 2.0 Library Part 3; the hierarchy and provisioning model is
the TCG TPM v2.0 Provisioning Guidance. Both are TCG publications, available
from the Trusted Computing Group.

---

## 4. Keys

### `platformctl tpm ek`

| Verb | Flags |
|---|---|
| `create` | `--algorithm` (default `RSA-2048`), `--persistent` (default **`true`**) |
| `info` | `--handle` (uint32, default `0x81010001`) |
| `certificate` | — |
| `delete` | `--handle` (default `0x81010001`), `--password` |

`--algorithm` accepts `RSA-2048`, `RSA-3072`, `ECDSA-P256`, `ECDSA-P384`. An
unrecognised value fails locally with `ErrInvalidKeyAlgorithm` before any RPC.

**The daemon ignores the `create` flags.** It builds the key the `tpm.ek`
section configures and makes it persistent at `tpm.ek.handle`.

```bash
platformctl tpm ek info
platformctl tpm ek create
platformctl tpm ek certificate > ek.pem
```

**`ek certificate` prints PEM, never raw DER.** The code converts before
printing because raw DER contains bytes (`ESC`, `Shift-Out`) that corrupt a
terminal. JSON and YAML output get the
same PEM-safe string.

**`ek delete` removes only the configured EK.** A `--handle` that is not
`tpm.ek.handle` is refused before the TPM is touched, with
`only the configured endorsement key … can be deleted`. The daemon ignores
`--password`. `srk delete` follows the same rules for `tpm.ssrk.handle`, so it
cannot remove the PlatformSRK.

### `platformctl tpm srk`

| Verb | Flags |
|---|---|
| `create` | `--algorithm` (default `RSA-2048`), `--persistent` (default **`true`**), `--parent` (uint32, default `0x81010001`), `--parent-password` |
| `info` | `--handle` (uint32, default `0x81000001`) |
| `delete` | `--handle` (default `0x81000001`), `--password` |

**The daemon ignores the `create` flags here too.** It builds the SSRK the
`tpm.ssrk` section configures, at `tpm.ssrk.handle`. The SSRK is an owner
hierarchy primary key and has no parent.

`srk info --handle` defaults to the **SSRK** handle (`0x81000001`). The
PlatformSRK at `0x81000002` is a different key and must be named explicitly.

**`srk info --handle` works the same on every transport.** A handle naming
neither key is an error.

```bash
platformctl tpm srk create
platformctl tpm srk info --handle 0x81000002        # the PlatformSRK
```

### `platformctl tpm certify`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--handle` | string | | Persistent key handle, `0x` hex or decimal (**required**) |
| `--password` | string | `""` | Authorization of the key being certified |
| `--nonce` | string | `""` | Verifier nonce as hex, at most 64 bytes |

The IAK signs a `TPMS_ATTEST` naming the key (TPM2_Certify), over the nonce,
so a verifier holding the IAK public key can prove the key is resident in this
TPM. It calls the SDK `Certify`, so it works on every transport ([api.md](api.md)
§5) and needs `tpm:read`.

```bash
platformctl tpm certify --handle 0x81000001
platformctl tpm certify --handle 0x81000001 --nonce 0011aabb -o json
```

**Byte fields print as hex**: `certify_info`, `signature`,
`attesting_key_public` and `attested_key_public` (PKIX DER) and `nonce`, beside
`key_handle` and `signature_algorithm`. A handle that does not parse
(`ErrInvalidTPMHandle`) or a nonce that is not hex (`ErrInvalidCertifyNonce`)
fails before any RPC; a transient handle or a nonce over 64 bytes is refused by
the daemon (`ErrCertifyFailed`).

---

## 5. Sealing, NVRAM and the event log

**`seal`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--cn` | string | | Common name for the sealed object (**required**) |
| `--data` | string | `""` | Data to seal — **a raw string, not base64** |
| `--password` | string | `""` | Authorization for the sealed object |
| `--parent` | uint32 | `0x81000001` | Parent SRK handle |
| `--parent-password` | string | `""` | Parent key password |
| `--pcrs` | int slice | none | PCR indices to bind to, comma-separated |
| `--pcr-bank` | string | `sha256` | `sha1`, `sha256`, `sha384`, `sha512` |
| `--overwrite` | bool | `false` | Replace existing sealed data with this CN |

**`unseal`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--cn` | string | | Common name of the sealed object (**required**) |
| `--password` | string | `""` | Authorization |
| `--parent` | uint32 | `0x81000001` | Parent SRK handle |
| `--parent-password` | string | `""` | Parent key password |
| `--pcrs` | int slice | none | PCR indices |
| `--pcr-bank` | string | `sha256` | Bank |

```bash
platformctl tpm seal   --cn db-master --data "$SECRET" --pcrs 7,9 --password "$PW"
platformctl tpm unseal --cn db-master --password "$PW"
```

**Some flags are not acted on.** The daemon ignores `--parent`,
`--parent-password` and `--overwrite`, and for `unseal` also `--pcrs` and
`--pcr-bank`: the policy stored with the sealed object decides which PCRs must
match.

**Encoding differs from `platformctl vtpm`.** `vtpm seal --data` is base64;
`tpm seal --data` is a raw string, passed through as `[]byte(opts.Data)`. Binary
secrets need a shell that can pass the bytes intact.

**`unseal` writes the secret to stdout** in `table` mode with no trailing
newline, and into a `data` field in `json`/`yaml` mode. Redirect it; do not let
it land in a terminal scrollback.

**`--pcrs` binds the object to those PCR values.** It unseals only while they
still match — that is the point, and it is also why an unseal that worked
yesterday fails after a firmware or bootloader change.

**`nvram`**

| Verb | Flags |
|---|---|
| `define` | `--index` (**required**), `--size` (**required**), `--password`, `--attributes` (string slice, e.g. `AUTHWRITE`, `AUTHREAD`) |
| `write` | `--index` (**required**), `--data` (**required**), `--password`, `--offset` (default `0`) |
| `read` | `--index` (**required**), `--password`, `--offset` (default `0`), `--size` (default `0` = all), `--hex` |
| `delete` | `--index` (**required**), `--password` |

```bash
platformctl tpm nvram define --index 0x01800001 --size 256 --attributes AUTHWRITE,AUTHREAD
platformctl tpm nvram write  --index 0x01800001 --data "hello"
platformctl tpm nvram read   --index 0x01800001 --hex
platformctl tpm nvram delete --index 0x01800001
```

`--index` is a `uint32` flag, so hex literals (`0x01800001`) work. The daemon accepts
`0x01000000`–`0x01FFFFFF`, the whole NV handle range, and refuses any other
index before the TPM is touched. Inside it, TCG's registry gives
`0x01000000`–`0x013FFFFF` to the TPM's maker, `0x01400000`–`0x017FFFFF` to the
platform's maker, `0x01800000`–`0x01BFFFFF` to the owner and
`0x01C00000`–`0x01FFFFFF` to indexes TCG assigns, such as those of EK
certificates (Registry of Reserved TPM 2.0 Handles and Localities, version 1.2,
§2.2.2, table 2). Neither the daemon nor the TPM enforces the ranges.

**`eventlog`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--format` | string | `text` | `json`, `text`, `binary` |

The daemon always returns the binary TCG event log and ignores the requested
format; the output names it `tcg2`. `binary` prints the log as hex. `json` and
`text` print the raw bytes unchanged: neither turns the events into JSON or
readable text. Use `--format binary` for anything you display or parse. The
output also carries the event count, but not the parsed entries; those are in
the gRPC `GetEventLog` and `GET /api/v1/tpm/eventlog` replies.

---

## 6. Verbs that exist and do nothing

Six verbs are registered, appear in `--help`, and return
`ErrDaemonConnectionRequired` **unconditionally** — before any connection is
attempted. They are not "broken when the daemon is down"; they are unwired.

| Verb | Error operation string | Long help advertises (none registered) |
|---|---|---|
| `tpm install` | `install` | `--so-pin` |
| `tpm destroy` | `destroy` | `--lockout-password`, `--confirm` |
| `tpm policy` | `policy` | positional `create` / `session` |
| `tpm extend` | `extend` | (none) |
| `tpm enroll` | `enroll` | `--acme-server`, `--cn`, `--ip`, `--force` |
| `tpm xkms` | `xkms` | `--parent`, `--parent-password`, `--parent-policy`, `--password`, `--ca`, `--tls`, `--hmac`, `--policy`, and positional `generate` / `delete` / `info` |

The message is `daemon connection required: operation '<op>' not yet supported`.

Two consequences worth stating plainly:

- **The platform PCR cannot be extended from the CLI.** `tpm extend` is the verb
  for it and it does not work. The extension happens automatically in
  `App.OpenTPM` on every boot; over the API it is gRPC `ExtendPCR`, REST
  `POST /api/v1/tpm/pcrs/extend`, QUIC `SubOpTPM2ExtendPCR` and MCP
  `platform_tpm_pcr_extend` ([api.md](api.md) §5).
- **ACME device enrollment cannot be driven from `platformctl tpm`.** The
  platform enrolls the device itself (`App.EnrollIdentity`) when
  `acme.client.enrollment` is configured
  ([attestation.md](attestation.md#idevid-attestation-via-acme-enroll-01)).

`tpm seal` has no `--policy` flag: PCR binding is `--pcrs`, and the sealed
object's authorization is `--password`.

---

## 7. Device identity

### `platformctl tpm idevid`

| Verb | Flags |
|---|---|
| `generate` | `--algorithm` (default `ECDSA-P256`), `--overwrite` |
| `info` | — |
| `delete` | — (refused, see below) |
| `csr` | `--common-name`, `--organization`, `--country`, `--state`, `--locality`, `--organizational-unit` |
| `install` | `--cert-file` (**required** — `MarkFlagRequired`, PEM) |
| `certificate` (alias `cert`) | — |

**The `generate` and `csr` flags are not acted on.** The daemon builds the keys
from `tpm.idevid` and `tpm.iak`, and a CSR from the device's own keys and EK
certificate, so the subject flags do not reach it. `iak generate` answers
`AlreadyExists` when the daemon already holds an IAK. The CSR is a binary
TCG-CSR-IDEVID structure, not PEM. `--cert-file` on `install` is enforced
locally.

**`idevid generate` and `idevid csr` need the EK certificate**, which the CSR
carries. `generate` reads it before it creates a key, so a TPM without one is
left unchanged and the command exits `1`. §8 names the calls that import an EK
certificate.

**`delete` is refused.** The key is
TPM-resident and the daemon does not evict it: every transport answers
`FailedPrecondition` and changes nothing — no key, no certificate, no state.
The command prints nothing on stdout, writes
`Error: IDevID key delete refused: the key is TPM-resident and is not evicted; nothing was changed`
to stderr and exits `1`. The same holds for `tpm iak delete`.

### `platformctl tpm iak`

Identical shape: `generate`, `info`, `delete`, `csr`, `install`,
`certificate` (alias `cert`), with the same flags.

`--algorithm` on both accepts `ECDSA-P256` (default, TCG-preferred),
`ECDSA-P384`, `RSA-2048`, `RSA-3072`.

### `platformctl tpm idevid chain`

Prints the server's verdict on the device's IDevID certificate chain, then every
known certificate, the device's first. It takes no flags of its own.

| Verdict | Meaning |
|---|---|
| `valid` | The chain ends at a root the platform trusts and every certificate is in force |
| `invalid` | `Position`, `Certificate` and `Reason` name the first certificate that fails |
| `incomplete` | The same three lines name the certificate that is missing |

The command exits `0` for each of these verdicts: a script reads
`.verdict.status` from `-o json`. It fails when the device holds no IDevID
certificate.

### `platformctl tpm idevid ldevid create`

An LDevID (IEEE 802.1AR) is a locally significant, CA-issued **operational**
identity layered on the permanent IDevID **birth** identity. Issuance is refused
unless the device has a currently valid IDevID certificate installed.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--common-name` | string | the IDevID CN | Subject CN |
| `--organization` | string | `""` | Subject O |
| `--organizational-unit` | string | `""` | Subject OU |
| `--country` | string | `""` | Subject C (2 letters) |
| `--state` | string | `""` | Subject ST |
| `--locality` | string | `""` | Subject L |
| `--algorithm` | string | `ECDSA-P256` | `ECDSA-P256`, `ECDSA-P384`, `RSA-2048`, `RSA-3072` |
| `--handle` | string | `""` | Persistent handle; hex `0x…` or decimal. Empty means `0x81010102` |
| `--profile` | string | `""` | Platform CA certificate profile used for issuance |
| `--validity-days` | uint32 | `0` | `0` = CA/profile default |
| `--overwrite` | bool | `false` | Replace an existing LDevID key at the handle |
| `--out` | string | `""` | Write the issued certificate PEM here; the CSR goes to `<out>.csr` |

```bash
platformctl tpm idevid generate
platformctl tpm idevid csr
platformctl tpm idevid install --cert-file ./node-01-idevid.pem
platformctl tpm idevid certificate
platformctl tpm idevid chain

platformctl tpm iak generate
platformctl tpm iak csr
platformctl tpm iak install --cert-file ./node-01-iak.pem

platformctl tpm idevid ldevid create \
    --common-name node-01.example.com \
    --algorithm ECDSA-P256 \
    --out ./node-01-ldevid.pem
```

**`--handle` on `ldevid create` is a string, not a uint32 flag**, unlike
`--handle` on `ek info` / `srk info`. It parses both hex and decimal.

**There is no `ldevid info`, `ldevid delete` or `ldevid certificate`.** `create`
is the only LDevID verb.

---

## 8. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Quote the physical TPM | **No CLI verb anywhere.** `platformctl attestation` reads the control plane's stored reports, verdicts and manifests and never quotes a device; `platformctl container attest` quotes a container's measurement ([`docs/attestation/cli.md`](../attestation/cli.md) §1). Direct quoting is gRPC `Quote`, REST `POST /api/v1/tpm/quote`, QUIC `0x0F`, MCP `platform_tpm_quote` — over TLS only, bound to the connection ([api.md](api.md) §5) |
| Verify a quote | gRPC `VerifyQuote`, REST `POST /api/v1/tpm/quote/verify`, QUIC `0x10`, MCP `platform_tpm_verify_quote` |
| Read or extend physical PCRs | Read: gRPC `GetPCRs`, REST `GET`/`POST /api/v1/tpm/pcrs`. Extend: gRPC `ExtendPCR`, REST `POST /api/v1/tpm/pcrs/extend`, QUIC `0x12`, MCP `platform_tpm_pcr_extend` |
| Attestation key (AK/IAK) create, get on the *TPMService* surface (delete is refused, [api.md](api.md) §8) | gRPC `CreateAK`/`GetAK`/`DeleteAK`, REST `/api/v1/tpm/ak`, QUIC `0x0C`–`0x0E` (named IAK), MCP `platform_tpm_iak*` |
| Import an EK certificate | gRPC `ImportEKCertificate`, REST `POST /api/v1/tpm/ek/certificate`, QUIC `0x08`, MCP `platform_tpm_ek_import_cert` |
| Get random bytes from the TPM | gRPC `GetRandom`, REST `POST /api/v1/tpm/random`, QUIC `0x14`, MCP `platform_tpm_random` |
| MakeCredential / ActivateCredential | gRPC, QUIC `0x20`/`0x21`, MCP; also the daemon REST listener's `POST /api/v1/tpm/make-credential` and `POST /api/v1/tpm/activate-credential` ([api.md](api.md) §1) |
| TPM capabilities, platform attributes | gRPC `GetCapabilities` / `GetPlatformAttributes`, REST `GET /api/v1/tpm/capabilities` / `GET /api/v1/tpm/platform`, QUIC, MCP `platform_tpm_capabilities` / `platform_tpm_platform` |
| NV index listing | QUIC `0x1B` and MCP `platform_tpm_nv_list` only |
| Virtual TPMs | `platformctl vtpm` — [`docs/vtpm/cli.md`](../vtpm/cli.md) |

---

## 9. Exit codes and output

`0` on success, `1` on failure (`cli.ExitCode`), with the structured error rendered in the
selected `--output` format. `--output json` is the form to parse; the `table`
renderer is for humans and its columns are not a stable interface. An
unsupported `--output` value fails with `cli.ErrInvalidOutputFormat`.

The exception is `tpm clear` without `--confirm`, which prints a warning and
exits `0` (§3).

---

## 10. Parity

The parity suite is `test/integration/tpm/`, run with
`make integration-test-tpm`.

| Interface | Test | Covers |
|---|---|---|
| `TPMCommands` (`commands.go`) | `TestTPMMultiProtocol` | `Info`, `Provision`, `Clear`, EK create, info, certificate and delete, SRK create, info and delete, `Seal`, `Unseal`, `EventLog`, the refused `idevid chain`, through six protocol adapters |
| `TPMAttrCommands` (`attrs_commands.go`) | `TestTPMAttrMultiProtocol` | `Capabilities`, `PlatformAttributes`, `ExtendPCR`, `MakeCredential`, `ActivateCredential` over the RPC transports; none has a CLI verb |
| `IdentityCommands` (`identity_commands.go`) | `TestIdentityCLI` | `status`, `device attributes`, `flush`, `iak info`, `iak csr`, `iak certificate`, `iak install`, the refused `iak delete`, `idevid certificate`, `idevid install` and `idevid ldevid create`, through `platformctl` |

The suite has no test for `nvram`, `certify`, `idevid generate`, `idevid info`,
`idevid csr`, `idevid delete` or `iak generate`.

---

## Worked examples and error messages

The `platformctl tpm` commands, by example. The
commands live in `pkg/cli/commands/tpm/` and call the daemon's `TPMService`.

### Seal and Unseal

`seal` takes the secret in `--data`; it reads no positional arguments and no
stdin. Objects are named by `--cn`.

```bash
# Seal with a password
platformctl tpm seal --cn my-secret --data "sensitive-data" --password "$PW"

# Seal to PCRs 7 and 9 (sha256 bank)
platformctl tpm seal --cn my-secret --data "sensitive-data" --pcrs 7,9

# Seal a file's contents
platformctl tpm seal --cn tls-private-key --data "$(cat server.key)"

# Unseal: table output prints the data as is
platformctl tpm unseal --cn my-secret > secret.txt
platformctl tpm unseal --cn my-secret --password "$PW"
```

The options are in [Sealing](engineering.md#seal-options). The daemon always seals
under the SSRK and does not act on `--parent`, `--parent-password` or
`--overwrite`; `unseal` also ignores `--pcrs` and `--pcr-bank` and uses the PCRs
recorded when the object was sealed. There is no `seal list` command.

### Examples

#### Provision and Seal Database Credentials

```bash
# 1. Provision TPM
platformctl tpm provision

# 2. Verify provisioning
platformctl tpm status
platformctl tpm ek info
platformctl tpm srk info

# 3. Seal database credentials
platformctl tpm seal --cn db-credentials --data "postgres://user:pass@localhost/db"

# 4. Unseal for use
DB_URL=$(platformctl tpm unseal --cn db-credentials)
```

#### Seal a TLS Private Key

```bash
openssl ecparam -genkey -name prime256v1 -noout -out server.key
platformctl tpm seal --cn tls-private-key --data "$(cat server.key)"

# Later, unseal for use
platformctl tpm unseal --cn tls-private-key > /run/secrets/server.key
chmod 600 /run/secrets/server.key
```

#### PCR Values

`platformctl tpm` has no PCR read or quote command. Read PCRs with the
`TPMService.GetPCRs` RPC and quote with `TPMService.Quote`
([Attestation](attestation.md)); `platformctl tpm eventlog` shows the
measurements behind them.

### Error Messages

| Error                  | Cause                    | Solution                     |
|------------------------|--------------------------|------------------------------|
| "TPM service not available" | Daemon has no TPM   | Check `tpm.device` and the device node |
| Authorization failure  | Wrong password           | Correct credentials          |
| Policy failure         | PCR state changed        | Re-seal after update         |
| Lockout                | Too many auth failures   | Wait, or clear the TPM (erases all keys) |

---
