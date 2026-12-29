# Configuration Secret Resolution — Using It

> **Status: NORMATIVE** · Scope: secret references in the platform configuration file · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## What this is

Your platform configuration file can name a secret instead of containing it:

```yaml
bmc:
  password: "kms://bmc/password?ensure=true&len=32&enc=base64"

tpm:
  platform-srk:
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
```

At boot the platform replaces each of those strings with the real value, in
memory, before anything uses it. The file on disk never contains a credential,
so it can be templated, committed, and shipped inside an installer image.

---

## Turn it on

```yaml
secrets:
  enabled: true       # off by default — nothing resolves without this
  local-kms: true     # refuse kms:// values when no KMS is available
  encrypted: true     # idevid://
  file: false         # file://  — leave off unless you know why
  remote-kms: false   # has no effect
  dynamic-secrets: false   # dynamic://
  xkms: false         # does not work, see the last section
```

Those seven keys are the whole surface. **If you have `auto-generate`,
`migrate-to-kms` or `update-config-file` in your config, delete them** — they
are not real keys, although some shipped templates carry them.

**Enable the scheme before you use it.** A reference whose scheme is off, or
whose support was skipped at startup, is not replaced: the field keeps the text
of the reference. Look for `resolver enabled but` warnings in the startup log
after you change this section.

---

## Choosing a scheme

| Use | When |
|---|---|
| `kms://` | Almost everything. Shared service credentials, generated auth values, anything you might rotate. |
| `idevid://` | A per-node credential that must never work on another machine. Read its limit below first. |
| `file://` | Only when no KMS is reachable: airgap install media, a recovery shell, local development. |
| `dynamic://` | A short-lived, leased credential generated on demand. |
| `xkms://`, `remote-kms://` | Do not use. See the last section. |

### `kms://` — the default

```yaml
# Generate on first boot, return the same bytes on every boot after.
password: "kms://ca/root/keys/0/password?ensure=true&len=32&enc=base64"

# Reference a secret something else created.
ssh-password: "kms://switches/core-01/ssh-password"
```

- `ensure=true` — create it the first time, return it thereafter.
- `len=N` — bytes for `base64`/`hex`/`raw`, digits for `numeric`.
- `enc=` — `base64` (URL-safe, unpadded: `len=32` → **43 characters**), `hex`
  (`len=32` → 64 characters), `numeric`, or `raw` (the `len` bytes verbatim).

**Changing `len` or `enc` after the secret exists is a breaking change.** You
get the error *"stored secret spec does not match requested spec"*, not a
regenerated secret. Delete the KMS path first,
or deploy onto a clean secret store.

**The path is used exactly as you write it.** `kms://bmc/password` reads the
secret named `bmc/password`; no tenant or node name is added. Nodes that share a
secret store and use the same path share the secret. Put the node name in the
path when each node needs its own.

**Storing a value yourself.** The reference returns the stored bytes unchanged,
so the secret must be stored as raw bytes. The MCP tool `secret_store` does that
(`secret_id` is the path, `data` the value in base64). `platformctl kms secrets
store` and the REST API store the value inside a JSON document, and a reference
to such a secret puts the whole document in the field.

### The one rule that bites people: `enc=raw` for TPM auth values

A TPM authorization value is capped at one digest — **32 bytes** on a SHA-256
TPM. `len=32&enc=base64` produces 43 characters, overflows the cap, and the TPM
rejects the operation with `TPM_RC_SIZE`.

Use `?ensure=true&len=32&enc=raw` for every field whose value becomes a TPM auth
value:

| Field | Why |
|---|---|
| `webservice(s)[*].key.password` | `platform-policy: true` seals it into a TPM keyed-hash object |
| `acme.client.account.key.password` | same, plus the `TPM2_Create` auth when `store: tpm2` |
| `tpm.platform-srk.srk-auth` | Platform SRK authorization value |
| `certificate-authority.identity[*].keystores.tpm2.srk-auth` | CA TPM keystore SRK auth |

**The trigger is `platform-policy: true`, not `store:`.** A key with
`store: software` and `platform-policy: true` still gets sealed, so the cap
still applies.

Everything else keeps `enc=base64` — notably every
`certificate-authority.identity[*].keys[*].password` (a PKCS#8 encryption
password) and `bmc.password` (an IPMI/Redfish credential that must stay
printable ASCII).

### `idevid://` — bound to one machine

```yaml
bmc:
  password: "idevid://BQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk..."
```

Encrypted with RSA-OAEP/SHA-256 to that node's IDevID certificate. Only that
node's TPM can decrypt it — the private key never leaves the chip.

Produce a value:

```bash
openssl pkeyutl -encrypt \
  -pubin -inkey <(openssl x509 -in node-idevidcert.pem -pubkey -noout) \
  -pkeyopt rsa_padding_mode:oaep \
  -pkeyopt rsa_oaep_md:sha256 \
  -in secret.txt | base64 -w0
```

Both `idevid://<blob>` and `idevid:<blob>` are accepted, and both standard and
URL-safe base64 work.

**It does not resolve on an ordinary start.** The platform reads the
configuration before it opens the TPM. The log then says `idevid resolver enabled
but IDevID decrypter not available` and the field keeps the reference text. Use
`kms://` for any value the node needs at every start.

**There is no rotation.** Changing the value means re-provisioning the node.
That is the price of binding a secret to one chip.

### `file://` — the escape hatch

```yaml
secrets:
  enabled: true
  file: true            # opt-in; off by default

bmc:
  password: "file:///run/secrets/bmc-password"
```

The file's bytes **are** the secret: no base64 decoding, no trimming. A trailing
newline is part of the value — `printf` rather than `echo` when you create one.

An empty file is an error. A missing or unreadable file is an error.

**Never enable `file:` on a node that can reach a KMS.** The secret sits in
plaintext on disk.

### `dynamic://` — leased credentials

`dynamic://role-name[/ttl]`, for example `dynamic://database-readonly/1h`. Turn
it on with `secrets.dynamic-secrets: true`. The TTL is a Go duration (`1h`, `30m`, `24h`) and
must be positive; omit it to use the role's default.

**The resolved value is a JSON document**, not a password: credential ID, type,
a data map, the lease ID, and expiry timestamps. A plain password field will get
that JSON. Assign it to a field that expects a structured credential.

---

## Inspect a config file

```bash
platformctl bootstrap secrets status --config /etc/trusted-platform/config.yaml --show-uris
```

`--show-uris` prints **masked** URIs — scheme plus two path segments, then
`/***`. Nothing prints a value.

`status` and `verify` see only `kms://`, `remote-kms://`, `env://` and
`idevid://` references. They say nothing about a `file://`, `dynamic://` or
`xkms://` reference, so `No secret URIs found` does not prove that the file has
none. A reference under a nested key can be counted twice.

---

## Move existing secrets into the KMS

The daemon does not resolve `env://` references. Replace them before you use the
file on a node.

1. List what would change. This reads the secrets and changes nothing:

   ```bash
   platformctl bootstrap secrets migrate \
       --config /etc/trusted-platform/config.yaml --dry-run
   ```

   The table masks the new path. Add `--output json` to see it in full, in
   `new_uri`. It is `config/` and then the keys that lead to the field, joined
   with `/`: `bmc.password` becomes `config/bmc/password`. A nested value can be
   listed a second time under its last key alone; ignore that line.
2. Store each value as raw bytes under its full path, for example
   `config/bmc/password` (see `kms://` above).
3. Rewrite the file. A backup is taken unless you pass `--no-backup`:

   ```bash
   platformctl bootstrap secrets migrate \
       --config /etc/trusted-platform/config.yaml
   ```

**Do not skip step 2.** `migrate` rewrites the references to
`kms://config/<path>` but **does not store the values**. Without step 2 the
daemon refuses to start with "secret not found". Keep the old source of each
value until the daemon has started with the new file.

**References inside a YAML list are not rewritten**, although the summary can
count them. Read the new file and change those by hand.

If the rewrite fails, the backup is restored. Without `--force`, a value that
cannot be read stops the command before anything is written.

---

## Test a single URI

```bash
platformctl bootstrap secrets resolve "env://DATABASE_PASSWORD"
platformctl bootstrap secrets resolve "env://DATABASE_PASSWORD" --raw
```

`--raw` prints the plaintext. Do not use it on a shared or recorded terminal.

**This command only resolves `env://`.** `kms://` returns *"secrets service is not
yet implemented in the platform KMS"*; `remote-kms://` and `idevid://` return
*"resolver not available"*; `file://`, `dynamic://` and `xkms://` are not
recognised at all. The daemon resolves a different set and does not resolve
`env://`, so a clean `verify` is not a boot guarantee.

---

## Troubleshooting

**The daemon refuses to start with "bootstrap secret resolution".**
Working as intended: one or more URIs could not be resolved, and the platform
would rather refuse than pass a literal `kms://...` string to the TPM as a
password. **The log names each failed field** — look for
`secret reference unresolved` lines with a `field` value.

**The error says the secrets service is not available and the config uses
`kms://`.**
There is no reachable secrets service, and the platform refuses to continue.
Either make the KMS reachable, or switch those fields to a scheme this node
can resolve.

**`TPM_RC_SIZE` from a TPM operation.**
A TPM auth value is longer than 32 bytes. You almost certainly have
`enc=base64` where you need `enc=raw`. See the rule above.

**"secret not found" for a Secure Boot key on first boot.**
Secure Boot PK/KEK/DB references are keypairs and certificates, not random
bytes, so they carry no `?ensure=true` and nothing generates them implicitly.
They are provisioned in a step that runs *before* the secret walk. If that step
did not run, the walk correctly reports them missing.

**"stored secret spec does not match requested spec".**
You changed `len` or `enc` on a secret that already exists. Delete the KMS path
first, or deploy onto a clean secret store.

**A `file://` secret is rejected as empty.**
The file is zero bytes. Note also that a file created with `echo` has a trailing
newline that becomes part of the secret — use `printf '%s'`.

**An `idevid://` value stopped working after you moved the disk.**
It was encrypted to the old machine's TPM. It cannot decrypt anywhere else.
Re-provision.

**A secret resolves but the value is JSON you did not expect.**
Either a `dynamic://` reference, which returns a credential document, or a
`kms://` reference to a secret stored with `platformctl kms secrets store` or the
REST API. Store the second one as raw bytes (see `kms://` above).

**Warnings at startup like "idevid resolver enabled but IDevID is not
configured".**
The scheme is on but something it needs is missing, so it was skipped. Startup
continues, and every field that uses the scheme keeps the reference text. Change
those fields to `kms://`.

---

## Two schemes that do not work

**`xkms://`**: with `secrets.xkms: true`, any `xkms://` reference stops the
daemon at startup, because nothing can answer it.

**`remote-kms://`**: any such reference stops the daemon at startup when the
platform runs with its own KMS, because no remote server is connected.

Use `kms://` for both.

---

## Where to go next

- [cli.md](cli.md) — the four `bootstrap secrets` verbs, and exactly what they can resolve
- [architecture.md](architecture.md) — how the feature works and its trust boundaries
- [config-secret-schemes.md](config-secret-schemes.md) — the `kms://`, `idevid://` and `file://` reference
- [`docs/kms/`](../kms/) — where `kms://` values actually live
- [`docs/provisioning/`](../provisioning/) — getting secrets onto a node during install
