# Barrier — Operator Guide

> **Status: NORMATIVE** · Scope: operating the platform barrier and finding the per-tenant barrier · Last verified: 2027-01-02
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · user (this file).

## What the barrier is

The barrier is the encryption layer over the platform's stored secrets. While it
is **sealed**, nothing behind it can be read, and `platformd` serves only three
gate routes. Once it is **unsealed**, `platformd` starts its normal transports.
A node sealed with a passphrase waits for you at every start. A node sealed to its
TPM opens by itself.

The model is described in [architecture.md](architecture.md).

## Before you start

With the default `quicbaas.transport`, `embedded`, the store is a node built into
`platformd`. That node is always sealed, with or without a `barrier:` section,
unless you set the strategy `none`. Choose the strategy before the first start:

| `barrier.seal_strategy` | What happens at a start |
|---|---|
| `auto` (default, also when the key is empty or absent) | Uses `tpm2` if this machine's TPM can seal the node, else `passphrase`. The log says which, and why the TPM was not used |
| `tpm2` | The node opens by itself on this machine in its measured state. The first start is refused if the TPM cannot seal it |
| `passphrase`, or its alias `software` | The node waits for your secret at every start |
| `pkcs11` | The node is sealed by the PKCS#11 module |
| `none` | The node is not sealed and refuses to store secrets. Not for production |
| `shamir` | Refused on the built-in node. Only a separate quicbaasd splits its seal M of N |

```yaml
barrier:
  seal_strategy: auto
```

**The first start records the strategy in the data directory, and that record
holds from then on.** `auto` keeps to the record, even if the TPM changes later.
Naming another strategy refuses the start. To change the strategy, start on a new
data directory.

**A store made by a release that did not seal it cannot be opened.** The start is
refused and names the data directory. Set up the node again on a new
`quicbaas.data-dir`.

### Limits

- Sealing to the TPM needs a non-empty `tpm.golden-pcrs`; with an empty list `auto` takes the passphrase.
- An explicit `tpm2` on a TPM that is not provisioned is refused; provision it first, or use `auto`.
- The daemon does not start when the configured TPM is missing, whatever the strategy.
- The recovery key of a sealed node is made on request only, and the platform never shows one.
- A node that the TPM opens runs no `/init` and so issues no admin bundle.
- `pkcs11` is handed to the node by name only; it has no settings of its own under `barrier:`.

## First start on a new node

This section applies to a node sealed with a passphrase. A node that its TPM
opens starts without the gate.

`platformd serve` starts in the barrier gate, before it builds the node. Only the local Unix socket and
`127.0.0.1:9446` answer, and they answer only `/healthz`, `/init` and `/unseal`.

Check the state:

```sh
curl -s http://127.0.0.1:9446/healthz
# {"state":"uninitialized","ready":false}

curl -s --unix-socket /run/platformd.sock http://localhost/healthz
```

Initialize:

```sh
curl -s -X POST http://127.0.0.1:9446/init \
  -H 'Content-Type: application/json' \
  -d '{"so_pin":"<so-pin>","user_pin":"<user-pin>","hostname":"<node-fqdn>"}'
```

The request stays open while the node is built, and is then answered with the
admin bundle. That also holds when the same start provisions the TPM: you are
asked once.

For an M-of-N ceremony add `"threshold": 3, "shares": 5` and the five Security
Officers who will hold the shares, each with a CSR for their own key:
`"officers": [{"username":"alice","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----..."}, ...]`.
`platformctl init --officer alice=alice.csr ...` builds this for you. The full
request is in [api.md §2](api.md#2-the-barrier-gate). On the built-in node the
officers' shares do not unseal the node: it opens only with the whole user PIN.
On a separate quicbaasd with `barrier.seal_strategy: shamir`, they do.

**Keep the user PIN.** It is the secret the node is sealed with, and you need it
at every later start. Without it the store cannot be opened. With `shamir`, only
a quorum of officer shares unseals the barrier.

When the barrier reports `unsealed`, the gate closes and the normal transports
start. `/init` works once: while the gate is open on an initialized node, it answers `409`.

**Do the first init yourself, from the node.** The gate routes have no
authentication. The first local caller to reach `/init` on a new node sets its
PINs.

## Unsealing after a restart

A node sealed with a passphrase opens the gate again, in state `sealed`, and is
not built until you give the secret:

```sh
curl -s -X POST http://127.0.0.1:9446/unseal \
  -H 'Content-Type: application/json' -d '{"secret":"<user-pin>"}'
```

With Shamir on a separate quicbaasd, each officer submits a share until the threshold is met:

```sh
curl -s -X POST http://127.0.0.1:9446/unseal \
  -H 'Content-Type: application/json' -d '{"share":"<share>"}'
# {"state":"unsealing","sealed":true,"shares_provided":1,"required":3}
```

A wrong secret answers `403`, and the gate goes on waiting for the right one. On
the built-in node a body without `secret` answers `400`, a share included. For a
separate quicbaasd, a wrong secret or share answers `500` with the reason in
`error`, and a body with neither field answers `400`.

While shares are still arriving, `/healthz` and the `/unseal` response report
`unsealing`.

If `quicbaas.transport` connects `platformd` to a separate quicbaasd, you can
unseal that daemon directly with
`platformctl barrier unseal --passphrase <pp>` or
`platformctl barrier unseal-shares --shares-file <shares-file>`.
`platformd` notices within about a second and releases the gate. With the
default `embedded` transport the store runs inside `platformd`, so use the gate.

## Checking status on a running node

```sh
platformctl barrier status
```

This asks quicbaasd. To ask `platformd`, call `BarrierService.GetStatus`
through the platform Go SDK; platformctl has no verb for it.

## Sealing

```sh
platformctl barrier seal          # asks for confirmation
platformctl barrier seal -y       # no prompt
```

Every data-plane read and write fails until the next unseal. Sealing takes no
PIN; `--so-pin` is rejected.

Sealing a running node does not reopen the gate. Unseal it with
`platformctl barrier unseal` or `unseal-shares` on a separate quicbaasd, or with
`BarrierService.Unseal` on `platformd`.

## Rekeying

Rekeying works only on a Shamir barrier, which the built-in node does not offer,
and only while it is unsealed. Give both
`--threshold` and `--total`, even to keep the current numbers:

```sh
platformctl barrier rekey --so-pin <so-pin> --threshold 3 --total 5
```

Every earlier share stops working, claimed or not. New shares are sealed to the
enrolled Security Officers. Nothing is printed; each officer claims a share with
`platformctl ceremony claim-share begin` and `complete`, described in
[`docs/bootstrap/`](../bootstrap/).

## Recovery keys

Generate a separate recovery share set. Like rekey shares, recovery shares are
sealed to officers, not printed. Recovery officers claim them through the
upstream recovery share claim; platformctl has no verb for it:

```sh
platformctl barrier recovery generate --threshold 3 --total 5 --so-pin <so-pin>
```

Unseal a sealed barrier with a quorum of recovery shares:

```sh
platformctl barrier recovery recover --share <s1> --share <s2> --share <s3>
```

`platformd` has no recovery route. These verbs go to quicbaasd only.

## Pointing platformctl at quicbaasd

`platformctl barrier` talks to quicbaasd, not to `platformd`. `--transport`
does not change that. If quicbaasd is not at `/run/quicbaas.sock`, set
`quicbaas_addr` in the CLI context, or export `PLATFORMCTL_QUICBAAS_ADDR`.
[cli.md §2](cli.md#2-where-the-verbs-go) has the full rules.

## Troubleshooting

| Symptom | Cause |
|---|---|
| `platformd` never stops at the gate | The TPM opened the node, or the strategy is `none`. The log names the strategy |
| The start fails: the store was `made by a release that did not seal it` | Start on a new data directory |
| The start fails: the configured strategy is not the recorded one | Set the strategy back to the recorded one, or to `auto` |
| The start fails: the TPM cannot seal the node | The strategy is `tpm2`; the error names what the TPM lacks. Correct it, or use `auto` on a new node |
| The start fails: `split M of N is not available on the built-in node` | Remove `shamir`, `shamir_threshold` and `shamir_shares`, or connect to a separate quicbaasd |
| `/unseal` answers `403` | The secret is wrong. It is the user PIN of the first start |
| `/init` or `/unseal` answers `503` and says to send the same request again | The daemon stopped or began its start over while it held the request |
| `/init` answers `500` for the configured strategy | `barrier.seal_strategy` is `none`; choose another |
| `/unseal` answers `409` with state `uninitialized` | Run `/init` first |
| `/healthz`, `/init` and `/unseal` answer `503` with `barrier state cannot be read` | The daemon cannot read the barrier's status. This does not mean the node is uninitialized. The `platformd` log has the reason; the gate keeps trying and recovers by itself once the status can be read |
| `platformctl barrier ...` fails with `ErrQuicBaaSNotConfigured` | No quicbaasd address; see above |
| `platformctl barrier init` rejects `--so-pin` | The strategy is `none`, or `--user-pin` is missing; see [cli.md §4](cli.md#4-validation) |

## Tenant barriers

Each tenant has its own barrier, operated with `platformctl tenant barrier`. It
never touches the platform barrier. See
[`docs/tenant/user.md`](../tenant/user.md#per-tenant-barriers) and
[`docs/tenant/cli.md`](../tenant/cli.md#5-platformctl-tenant-barrier).
