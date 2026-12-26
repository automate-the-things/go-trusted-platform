# Linux IMA — CLI

> **Status: NORMATIVE** · Scope: `platformctl` verbs for IMA · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

**No CLI surface: this feature has no `platformctl` verbs.**
`pkg/cli/commands/root.go` registers no `ima` group. IMA is configured through
the installer's `os.ima.*` block, and its state is read from the kernel's files.
The one command that shows any of it is `platformctl vpn posture`, which prints
the IMA `available`, `enabled` and `policy_loaded` flags the VPN agent collects
([`docs/vpn/cli.md`](../vpn/cli.md)).

An `ima` command group is **PLANNED**.

---

## 1. How to do it

### Turn IMA on

Not a CLI verb — an installer config change, applied at install time:

```yaml
os:
  ima:
    enabled: true
    policy: tcb
    hash-algorithm: sha256
    appraise-mode: "off"
    audit-enabled: true
```

Full key reference in [engineering.md](engineering.md) §6. The resulting kernel
parameters end up inside the UKI, which is signed when Secure Boot is enabled —
see [`docs/firmware/`](../firmware/).

### Check IMA state

```bash
# Is IMA present at all?
ls /sys/kernel/security/ima/

# Which parameters did this kernel boot with?
grep -o 'ima[^ ]*' /proc/cmdline

# How many measurements so far?
wc -l < /sys/kernel/security/ima/ascii_runtime_measurements

# Which policy is loaded?
cat /sys/kernel/security/ima/policy

# How many integrity violations?
cat /sys/kernel/security/ima/violations
```

### Read PCR 10

```bash
cat /sys/class/tpm/tpm0/pcr-sha256/10

# Which banks does this TPM expose?
ls /sys/class/tpm/tpm0/ | grep '^pcr-'
```

`platformctl tpm eventlog` reads the **firmware boot** event log
(`binary_bios_measurements`), not the IMA runtime log; `--format` (string,
default `text`) selects `text`, `json` or `binary`. They are different logs measuring different things; do not
substitute one for the other.

### Verify measurements

Go only, through `pkg/ima`:

```go
reader := ima.NewReader()
verifier := ima.NewVerifier()

log, err := reader.ReadEventLog()
if err != nil {
    return err
}
if err := verifier.VerifyPCR10AgainstTPM(log, ima.PCRBankSHA256); err != nil {
    return err
}
```

Read [architecture.md](architecture.md) §7 before you act on the result of that
last call — a mismatch is inconclusive until you have checked which bank the
log's template digest is actually in.

---

## 2. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/tpm/cli.md`](../tpm/cli.md) — the `platformctl tpm` verbs
