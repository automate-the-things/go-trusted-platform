# Platform Tenancy — CLI

> **Status: NORMATIVE** · Scope: `platformctl tenant` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.

---

## 1. Command group

```
platformctl tenant    Tenant management operations
```

Ten verbs on the group itself, three under `quotas` and four under `barrier`.
The code is in `pkg/cli/commands/tenant/`.

### Global flags

`platformctl` persistent flags (`init` in `pkg/cli/commands/root.go`), precedence
**flag > environment > config file > default**:

| Flag | Short | Default | Environment |
|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` (`unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded`) |
| `--server` | | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | `false` | |
| `--no-color` | | `false` | `NO_COLOR` |

Every verb needs a reachable daemon. `--transport embedded` runs in-process.

---

## 2. Lifecycle verbs

| Verb | Positional | Does |
|---|---|---|
| `create` | — | Creates a tenant |
| `list` | — | Lists tenants, one page at a time |
| `show` | `<tenant-name>` | Shows one tenant |
| `update` | `<tenant-name>` | Changes the display name, labels or annotations |
| `suspend` | `<tenant-name>` | Sets the tenant's state to `suspended` |
| `resume` | `<tenant-name>` | Sets the tenant's state back to `active` |
| `delete` | `<tenant-name>` | Deletes the tenant |
| `invite-owner` | `<tenant-name>` | Invites the tenant's first owner |

`usage` and `sync` are in §4. `show`, `suspend` and `resume` take no flags of
their own.

**Verbs take a tenant *name*, not an ID.** The REST and gRPC surfaces are
ID-keyed with a separate `by-name` lookup; the CLI is name-keyed throughout.
Every verb resolves the name first, so a tenant-bound caller can name its own
tenant and no other. The server refuses another tenant's name, and a name that
does not exist, with the same `PermissionDenied`. The system tenant and the
Unix-socket operator can name any tenant ([api.md](api.md) §7).

Every verb that looks up a name, except the `quotas` commands, prints the
server's answer when the lookup is refused or the server cannot be reached. The
`quotas` commands still report every failed lookup as
`tenant not found: <name>`; run `show` to see the reason.

Every verb runs on `unix`, `grpc`, `rest`, `quic`, `mcp` and `embedded`: the
SDK REST transport carries the name lookup, quotas and usage on the routes in
[api.md](api.md) §2–3, and the SDK MCP transport carries every method on the
daemon's MCP tools ([api.md](api.md) §7).

### `create`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--name` | string | required | Tenant name, unique |
| `--display-name` | string | the name | Name shown to people |
| `--isolation-class` | string | none | Isolation class the tenant asks for: `shared-network` or `dedicated-cluster` |
| `--max-vms` | int64 | `0` | Maximum number of VMs |
| `--max-containers` | int64 | `0` | Maximum number of containers |
| `--max-vcpus` | int64 | `0` | Maximum number of vCPUs |
| `--max-memory-gb` | int64 | `0` | Maximum memory in GB |
| `--max-bridges` | int64 | `0` | Maximum number of bridges |
| `--max-ports` | int64 | `0` | Maximum number of network ports |
| `--max-bandwidth-mbps` | int64 | `0` | Maximum bandwidth in Mbps |
| `--max-volumes-gb` | int64 | `0` | Maximum volume storage in GB |
| `--max-snapshots` | int64 | `0` | Maximum number of snapshots |

**`--isolation-class` can be refused, and then no tenant is created.** Any other
word is refused before the call. A class the deployment does not give is refused
by the server with `FailedPrecondition`; no deployment gives one yet, so both
words are refused today ([api.md](api.md) §2). A server too old to know isolation
classes would ignore the word, so the command asks first and fails with `the
server does not support tenant isolation classes`. Without the flag the tenant
has no class.

**The quota flags work in three sections**: compute (VMs, containers, vCPUs,
memory), network (bridges, ports, bandwidth) and storage (volumes, snapshots).
A section with no flag above `0` gets the server's defaults
([engineering.md](engineering.md) §9). A section with one flag above `0`
replaces the whole default section, so its other limits become `0`, which means
no capacity. Give every flag of a section, or none. The CLI has no flag for the
disk limit, so any compute flag here also sets the disk limit to `0`.

```bash
platformctl tenant create --name tenant-a --display-name "Tenant A"
platformctl tenant create --name tenant-b \
  --max-vms 20 --max-containers 100 --max-vcpus 80 --max-memory-gb 256
```

### `list`

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--limit` | `-l` | int32 | `50` | Maximum number of tenants to return |
| `--offset` | `-O` | int32 | `0` | Number of tenants to skip |

The table shows the name, the first 12 characters of the ID, the isolation class
and the creation time, then the total count. The JSON/YAML form is `{tenants, total, limit,
offset}`, each tenant `{id, name, created_at}`.

```bash
platformctl tenant list
platformctl tenant list --limit 100 --offset 100 --output json
```

### `show`

```bash
platformctl tenant show tenant-a
```

The table prints a limit of `0` as `unlimited`, and so do `quotas get`,
`quotas set` and `usage`. The server admits nothing against such a limit. The
JSON and YAML output carries the `0`.

### `update`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--display-name` | string | unchanged | New display name |
| `--labels` | `k=v,...` | unchanged | New set of labels |
| `--annotations` | `k=v,...` | unchanged | New set of annotations |

**`update` replaces maps, not entries.** `--labels` and `--annotations` each
replace the tenant's whole map; a flag not given leaves its map, and the display
name, as they are. An `update` with none of the three flags is refused before
any call. Quotas are not changed here: use `quotas set`.

```bash
platformctl tenant update tenant-a --display-name "Tenant A" --labels env=prod
```

### `suspend`, `resume` and `delete`

| Verb | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `delete` | `--force` | bool | `false` | Accepted; it changes nothing |

**`delete` does not ask for confirmation.** The tenant is deleted at once, with
or without `--force`.

**Suspension is reversible; deletion is not.** A tenant moves
`created → active ⇄ suspended`, and from each of these states to
`deleting → deleted`. `deleted` is terminal: no transition leaves it, so a
deleted tenant is replaced rather than restored. `suspend` changes the tenant's
state and nothing else.

**`created` can be neither suspended nor resumed.** `create` returns an `active`
tenant, but the daemon keeps the state in memory only, so after a restart every
tenant is `created` ([engineering.md](engineering.md) §6).

Re-running `suspend` on a suspended tenant succeeds — same-state transitions are
allowed so retried calls do not fail.

```bash
platformctl tenant suspend tenant-a
platformctl tenant resume tenant-a
platformctl tenant delete tenant-a
```

**`show` and `list` print the isolation class.** The table output of `show` has
an `Isolation Class` line and that of `list` an `ISOLATION CLASS` column:
`shared-network`, `dedicated-cluster`, or `none` for a tenant that shows no
class. The JSON and YAML output does not carry it. No tenant is given a class
yet, so every tenant prints `none` ([api.md](api.md) §2).

**`create`, `show` and `update` print the tenant's VRF.** The table output has a
`VRF` line with the VRF's name, such as `vrf-t1`, and an `L3VNI` line with its
number in the network plan. For a tenant with no VRF the `VRF` line says `none`
and there is no `L3VNI` line. The JSON and YAML output has `vrf: {name, l3vni}`,
left out for a tenant with no VRF. `list` does not show it, and no flag sets it:
the platform assigns the VRF when it creates the tenant and releases it on
`delete`. No traffic uses the VRF yet ([architecture.md](architecture.md)).

### `invite-owner`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--email` | string | required | Address of the user to invite |
| `--expires-in` | duration | `0` | Lifetime of the invitation; `0` keeps the server's lifetime of seven days. A negative value, and one above zero but under a second, are refused before any call |

Creates the invitation that makes the invited user the tenant's first owner
when accepted. The verb checks the address, resolves the name, then calls
`CreateInitialAdminInvitation` ([api.md](api.md) §2, §7). A name that does not
resolve ends with a non-zero exit before the call.

The CLI adds no permission check. The server requires all of these:

- The caller acts for the system tenant. A caller bound to any other tenant is
  refused with `PermissionDenied`.
- The caller is an IAM user, whom the server records as the inviter. A caller
  with none — the Unix-socket operator, admitted with no identity — is refused
  with `FailedPrecondition` ("sign in as an IAM user and retry").
- That user holds `tenant:write`, or the call is refused with
  `PermissionDenied`.
- The tenant has no owner yet, or the call is refused with `AlreadyExists`.

Call it as a system-tenant IAM user, over `grpc`, `rest`, `quic` or `mcp` with
that user's credential.

**The token is printed once.** The table, JSON and YAML forms all carry it;
hand it to the invited user and do not keep the output. The JSON/YAML form is
`{id, token, tenant_id, email, role, status, expires_at, created_at,
accepted_at, updated_at, invited_by_id}`; `accepted_at` and `updated_at` are
left out while empty.

```bash
platformctl tenant invite-owner tenant-a --email owner@example.com
platformctl tenant invite-owner tenant-a --email owner@example.com --expires-in 48h -o json
```

---

## 3. `platformctl tenant quotas`

| Verb | Positional | Does |
|---|---|---|
| `get` | `<tenant-name>` | Shows the limits; no flags of its own |
| `set` | `<tenant-name>` | Changes the limits whose flags are given, then prints the result |
| `check` | `<tenant-name>` | Asks whether an allocation would fit |

**`set` flags** — all `int64`, all default `0`:

| Flag | Meaning |
|---|---|
| `--max-vms` | Maximum number of VMs |
| `--max-containers` | Maximum number of containers |
| `--max-vcpus` | Maximum number of vCPUs |
| `--max-memory-gb` | Maximum memory in GB |
| `--max-bridges` | Maximum number of bridges |
| `--max-ports` | Maximum number of network ports |
| `--max-bandwidth-mbps` | Maximum bandwidth in Mbps |
| `--max-volumes-gb` | Maximum volume storage in GB |
| `--max-snapshots` | Maximum number of snapshots |

**Updates are partial.** Only a flag given on the command line is applied; an
omitted flag leaves the existing limit alone. **`0` is a real value meaning "no
capacity"**, so `--max-vms 0` stops new VMs from fitting. The CLI sends only the
sections whose flags were given; the server keeps the limits of every section
left out, and never changes usage. A `set` with no limit flag is refused before
any call.

**There is no disk flag.** The disk limit (`MaxDiskGB`) has no field on the
gRPC wire, so `set` keeps it as it is; `get` does not show it.

**Memory is given in GB and stored in MB.** `set` multiplies `--max-memory-gb`
by 1024. `check --resource memory` takes `--amount` in MB.

**`check` flags:**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--resource` | string | required | `vms`, `containers`, `vcpus`, `memory` (MB), `disk` (GB), `bridges`, `ports`, `bandwidth` (Mbps), `volumes`, `snapshots` |
| `--amount` | int64 | `0` | Amount to test; must be positive |

`check` asks whether the tenant could allocate the amount without going over its
quota. Nothing is allocated. Over quota is an answer, not an error: the command
succeeds with `allowed: false` and a `message` naming the limit. The JSON/YAML
form is `{tenant_id, tenant_name, resource, amount, allowed, message}`.
platformd refuses `volumes` with `InvalidArgument`, because it runs without the
quota enforcer that tracks them ([engineering.md](engineering.md) §9).

```bash
platformctl tenant quotas get tenant-a
platformctl tenant quotas set tenant-a --max-vms 20 --max-vcpus 80 --max-memory-gb 256
platformctl tenant quotas check tenant-a --resource vms --amount 2 -o json
```

---

## 4. Usage and sync

| Verb | Positional | Does |
|---|---|---|
| `usage` | `<tenant-name>` | Shows what the tenant uses beside each limit, as the server's usage tracker reports it; a limit of 0 is printed as unlimited. Storage in use is disk GB against the volume quota in GB. JSON/YAML: `{tenant_id, compute, network, storage}`, each resource `{used, max}` |
| `sync` | — | Asks the server to recount every tenant's usage and release expired quota reservations; safe to repeat. JSON/YAML: `{success}` |

Neither verb has flags of its own. platformd runs without a usage tracker and
without a quota enforcer, so `usage` reports `0` in use for every resource and
`sync` succeeds with nothing to do.

```bash
platformctl tenant usage tenant-a
platformctl tenant sync
```

---

## 5. `platformctl tenant barrier`

Per-tenant cryptographic barrier lifecycle. The barrier model is in
[`docs/barrier/`](../barrier/architecture.md#two-barriers); the platform
barrier has its own verbs, `platformctl barrier`
([`docs/barrier/cli.md`](../barrier/cli.md)).

| Verb | Positional | Flag | Type | Default | Meaning |
|---|---|---|---|---|---|
| `init` | `<tenant-name>` | `--passphrase-file` | string | | File that holds the passphrase, or `-` for standard input |
| | | `--threshold` | int32 | `0` | Leave at `0`; any other value is refused with `InvalidArgument`, since the service cannot split the barrier into shares |
| | | `--shares` | int32 | `0` | As `--threshold` |
| `unseal` | `<tenant-name>` | `--passphrase-file` | string | | File that holds the passphrase, or `-` for standard input |
| | | `--key-file` | string | | File whose every byte is the unseal key, or `-` for standard input |
| `seal` | `<tenant-name>` | — | | | |
| `status` | `<tenant-name>` | — | | | |

`init` and `unseal` take their secret from one source:

- With `--passphrase-file`, one line end (`\n` or `\r\n`) at the end of the file
  is not part of the passphrase.
- With `--key-file`, every byte is part of the key, a line end too.
- With no source, the command asks for the passphrase at the terminal, without
  echo. `init` asks twice and refuses two answers that differ. Without a
  terminal the command fails and names `--passphrase-file`.

An empty secret, a file longer than 64 KiB and two sources in one call are
refused before the daemon is called.

**Keep the passphrase.** The platform stores none, and a lost passphrase loses
the tenant's data.

JSON/YAML: `init` prints `{tenant_id, tenant_name, threshold, shares, success}`,
and `status` prints `{tenant_id, tenant_name, sealed, initialized, strategy,
hardware_backed}`.

```bash
platformctl tenant barrier init tenant-a
platformctl tenant barrier unseal tenant-a --passphrase-file tenant-a.passphrase
platformctl tenant barrier unseal tenant-a --key-file tenant-a.key
platformctl tenant barrier status tenant-a
platformctl tenant barrier seal tenant-a
```

A key held as hex or base64 text becomes a key file with one line. Each line
reads the text from a file, so the key is no argument of a command:

```bash
(umask 077; xxd -r -p tenant-a.hex > tenant-a.key)      # from hex
(umask 077; base64 -d tenant-a.b64 > tenant-a.key)      # from base64
```

**No flag takes the secret itself.** An argument of a command is recorded in the
shell's history and shown in the process table. The prompt, `--passphrase-file`
and `--key-file` keep the secret out of both.

**platformd has no per-tenant barrier configured, so all four verbs fail
there.** `init` and `unseal` are refused with `InvalidArgument`; `seal` and
`status` fail with `Internal`
([api.md](api.md) §8).

---

## 6. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Rotate the tenant DEK | REST `POST /api/v1/tenants/{id}/dek/rotate`, gRPC/Unix `RotateTenantDEK`, QUIC `0xEA`, MCP `tenant_rotate_dek` |
| Tenant DEK status | REST `GET /api/v1/tenants/{id}/dek`, gRPC/Unix `GetTenantDEKStatus`, QUIC `0xEB`, MCP `tenant_get_dek_status` |

platformd refuses both calls, because it runs with DEK isolation off
([api.md](api.md) §4).
