# Trusted Registry — Using It

> **Status: REFERENCE** · Last verified: 2026-12-27
> Task-oriented guide for operators and developers who publish and consume
> images from the platform's registry. How it is built is in
> [architecture.md](architecture.md) and [engineering.md](engineering.md).

---

## What this is

A container image registry that runs inside `platformd`. You store images in it,
sign them with a key the platform's key management holds, and pull them again
with `platformctl` or with standard container tooling.

If the content of an image is confidential, encrypt it in the ocicrypt
encrypted-layer format before you push it. The registry stores the encrypted
layers as they are, holds no layer key and never decrypts.

---

## Before you start

1. **A running `platformd`.** The registry starts with it; there is no switch to
   turn it on.
2. **A `platformctl` context** pointing at that daemon. Check with
   `platformctl context current`.
3. **Permission.** You need `registry:read` to list, inspect and pull,
   `registry:write` to push and `registry:delete` to delete. Over REST you need
   the `admin` role as well.
4. **A gRPC or Unix connection for push and pull.** Over REST and MCP
   `platformctl` can list, inspect, delete and show the status only. Over REST,
   add `--sort-by "" --sort-desc` to `registry list`.

---

## Check that the registry is up

```bash
platformctl registry status
platformctl registry list
```

The status shows the health, the version, the uptime and the number of images.

---

## Publish an image

`platformctl registry push` takes an image document: a JSON file with the
manifest, the configuration and the layers, as `platformctl registry pull` writes
it. To push an image from a build, use standard container tooling (below).

```bash
platformctl registry push registry.example.com/apps/api:1.4.2 --input ./api-1.4.2.json
```

### Sign it

Create the signing key once. The registry uses `registry-default` when you name
no key, and it never creates a key itself:

```bash
platformctl kms key generate registry-default --algorithm ecdsa-p256 --purpose sign
```

Then push with `--sign`:

```bash
platformctl registry push registry.example.com/apps/api:1.4.2 \
    --input ./api-1.4.2.json \
    --sign
```

To sign with another key, add `--signing-key-id <key>`. The key must be ECDSA
P-256 or P-384.

### Replace a tag

Pushing over an existing tag fails unless you pass `--overwrite`. Publish a new
tag instead where you can: after an overwrite, a deployment that names the tag
gets other content than before.

---

## Pull an image

```bash
platformctl registry pull registry.example.com/apps/api:1.4.2 \
    --output-file ./api-1.4.2.json
```

Without `--output-file` the image document goes to standard output. An encrypted
image comes back encrypted; whoever runs it needs the layer keys.

---

## Use standard container tooling

The registry serves the OCI distribution API on the platform's web address:

```bash
docker pull registry.example.com/apps/api:1.4.2
docker push registry.example.com/apps/api:1.4.2
```

A machine is admitted by its client certificate, when the platform's caller
policy accepts it. An operator is admitted by a token with the `admin` role.
Everyone else is refused.

---

## Look at an image

```bash
platformctl registry inspect registry.example.com/apps/api:1.4.2 --layers
```

An image the registry signed has annotations that start with
`org.letstrust.registry.`: they name the signing key and the algorithm, and hold
the signature. Show them with `--output json`.

---

## Remove an image

```bash
platformctl registry delete registry.example.com/apps/api:1.4.1
```

The command asks you to confirm; `--force` skips the question. `--dry-run` prints
what the command would act on and changes nothing.

Deleting removes the manifest and every layer that no other image uses. It cannot
be undone. An image pushed with container tooling is also stored under its
digest; that copy and its layers stay.

---

## Troubleshooting

**The web address answers 503 for every image request.**
The daemon runs without its registry, because the registry could not be built at
start. The reason is in the log of `platformd`.

**The push fails and names signing.**
Either the key does not exist, or it is not ECDSA P-256 or P-384, or the daemon
has no connection to key management. Create the key as shown above, or name an
existing one with `--signing-key-id`.

**The push fails and names encryption.**
`--encrypt` asks the registry to encrypt, and the registry does not. Encrypt the
image before the push and leave the flag out.

**The push fails because the tag exists.**
Use a new tag, or pass `--overwrite`.

**The push fails and says the image is invalid.**
The input is not an image document. A tar archive from `docker save` does not
work here; use `docker push`.

**Permission denied.**
Your identity lacks the permission for the operation, or, over REST, the `admin`
role.

**A machine's `docker pull` is refused.**
The answer is 401 when the platform does not trust the issuer of the client
certificate or finds no identity in it, and 403 when the caller policy refuses
the machine for another reason.

---

## Where to go next

- [cli.md](cli.md): every verb and flag
- [api.md](api.md): the same operations over REST, gRPC, MCP and in-process
- [architecture.md](architecture.md): how the registry is built
