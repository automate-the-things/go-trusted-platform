# Platform Tenancy — Using It

> **Status: REFERENCE** · Last verified: 2027-01-01
> What an operator does with tenants, in the order they do it. Internals are in
> [engineering.md](engineering.md).

---

## What a tenant is here

Not an account. A tenant on this platform is an identity boundary plus a quota:

| Piece | What it does |
|---|---|
| An **identity record** | Holds the tenant's users, groups and roles apart from other tenants' |
| A **quota** | Limits how much the tenant may consume |

The platform also defines a per-tenant data encryption key (DEK) and a
per-tenant barrier. The daemon does not turn either of them on, so the
operations on them are refused (see below).

**A tenant can have a VRF, and it is only a record today.** When the daemon has a
network plan, it gives each new tenant a VRF (virtual routing domain): a name and
a number, the L3VNI. Nothing on the network is configured from it yet, so
creating a tenant does not separate its traffic. A tenant has no VLAN range and
no OVS bridge.

**Users, groups and roles are a different thing.** IAM has its own tenant
scoping under `/api/v1/iam/tenants/...`. Creating something there does not
set a quota. If you want a platform tenant, use
`platformctl tenant create`.

**A tenant's own administrators manage its users, roles, policies and
invitations.** An administrator of the system tenant is refused them, and so is
the operator on the local Unix socket, who acts in the system tenant. The one
invitation that comes from the system tenant is
[the first owner's](#giving-the-tenant-its-first-owner).

---

## Prerequisites

1. A running daemon with the tenant service enabled.
2. An identity that may use it: creating, listing, updating, suspending and
   deleting tenants needs an administrator of the system tenant
   ([api.md](api.md) §7).

---

## Creating and running a tenant

```bash
platformctl tenant create --name tenant-a --display-name "Tenant A"
platformctl tenant list
platformctl tenant show tenant-a
```

The `show` output gives the tenant's ID, state, VRF and quotas. The `VRF` line has
the VRF's name and the `L3VNI` line its number. `VRF: none` means the tenant has
no VRF, because it was created without a network plan or before the daemon gave
VRFs, or that the daemon has no network plan now. You cannot choose the VRF, and a
tenant created without one is not given one when a plan is configured later.
`list` does not show it.

`list` and `show` print the tenant's isolation class: `shared-network` (the
provider's cluster, confined to the tenant's own serving set) or
`dedicated-cluster` (a cluster engine of its own). No tenant is given a class
yet, so both print `none`.

`create --isolation-class` asks for a class. A word that is neither class is
refused, and so is a class your deployment does not give. No deployment gives
one yet, so leave the flag out: with either class the command fails and creates
no tenant. It also fails, and creates none, against a server too old to know
isolation classes.

CLI verbs take the tenant **name**. The API is keyed by **ID**, with a separate
`by-name` lookup. That difference will bite when you script against both.
Signed in as a tenant, you can name only your own tenant; any other name is
refused the same way whether or not that tenant exists. Every verb runs over
every transport ([cli.md](cli.md)).

### Giving the tenant its first owner

A new tenant has no users. As a system-tenant administrator, invite its owner:

```bash
platformctl tenant invite-owner tenant-a --email owner@example.com --expires-in 72h
```

The output carries the invitation's token once: hand it to the invited user,
who becomes the tenant's owner on accepting it, and do not keep the output.
The address must be one that registration accepts: the command refuses any other
before it connects, and the server applies the same check. Without
`--expires-in` the invitation lasts seven days.

Call it signed in as your own user: the server records you as the inviter. The
operator on the local Unix socket has no user, so the call is refused there. A
tenant's own administrators cannot call it ([cli.md](cli.md) §2).

---

## The lifecycle, and the one-way door

```
created ──> active <──> suspended
   │          │             │
   └──────────┴─────────────┴──> deleting ──> deleted
```

A new tenant is `active` when `create` returns.

- **Suspend and resume are reversible.** Suspension is a recorded state. It does
  not cut the tenant's traffic or stop its workloads. Use it for anything you
  might undo.
- **`deleting` cannot be cancelled**, and **`deleted` is terminal**. No
  transition leaves it. A deleted tenant is not restored; create a new one. When
  `delete` succeeds the tenant's record is gone, so `show` no longer finds it. Its
  VRF is released, and a later tenant can get the same name and number.
- **Repeating an operation is safe.** Suspending an already-suspended tenant
  succeeds rather than erroring, so retries and reconciliation loops behave.

```bash
platformctl tenant suspend tenant-a
platformctl tenant resume tenant-a
platformctl tenant delete tenant-a   # no prompt, no undo
```

**A daemon restart forgets part of a tenant.** The daemon stores a tenant's ID,
names, timestamps, quota limits and VRF. It keeps the state, the labels and the
annotations in memory only. After a restart every tenant is in the state
`created`, a suspended one included. In that state `suspend` and `resume` are
refused, and `delete` works. Set the labels and annotations again with `update`.

The limits survive the restart, and `quotas get` shows them. `show` and
`quotas check` do not read the stored limits: until the next `quotas set` on the
tenant, `show` has every limit at `0` and `quotas check` admits nothing. Any
`quotas set` brings all the stored limits back for both.

---

## Quotas

```bash
platformctl tenant quotas get tenant-a
platformctl tenant quotas set tenant-a --max-vms 20 --max-vcpus 80 --max-memory-gb 256
```

**Only the flags you pass are changed.** An omitted flag leaves that limit
alone. `0` is a real limit meaning "no capacity", so
omitting a flag cannot be treated as setting it to zero. Setting a limit never
resets what the tenant already uses, and it keeps the disk limit, which the CLI
cannot set. `quotas set` with no limit flag is refused before it connects.

To set a limit to zero — genuinely blocking a resource — pass it explicitly:

```bash
platformctl tenant quotas set tenant-a --max-vms 0
```

**The tables print a limit of `0` as `unlimited`.** That is only how `show`,
`quotas get` and `usage` display it: a check against the limit admits nothing.
Add `--output json` to see the number.

`create` takes the same limit flags, but there one flag replaces its whole
section ([cli.md](cli.md) §2).

**Check the units.** `--max-memory-gb` is gigabytes at the CLI, and the API field
is in megabytes. Verify a value with `quotas get`.

Before provisioning something large, ask whether it fits:

```bash
platformctl tenant quotas check tenant-a --resource vcpus --amount 16
```

The daemon does not count what a tenant uses, so the check compares the amount
with the limit alone. Creating a VM or a container does not consult the quota.

---

## Per-tenant barriers

A barrier is a cryptographic seal over the tenant's data. Sealed means the data
is inaccessible until unsealed. What a barrier is, and how a tenant's barrier
differs from the platform barrier that gates `platformd` start-up, is explained
in [`docs/barrier/`](../barrier/user.md#tenant-barriers).

```bash
platformctl tenant barrier init tenant-a
platformctl tenant barrier status tenant-a
platformctl tenant barrier seal tenant-a
platformctl tenant barrier unseal tenant-a
```

`init` and `unseal` ask for the passphrase at the terminal. To unseal with key
bytes instead, name a key file with `--key-file`, or `-` for standard input. A
key held as hex or base64 text becomes a key file with one line:

```bash
(umask 077; xxd -r -p tenant-a.hex > tenant-a.key)      # from hex
(umask 077; base64 -d tenant-a.b64 > tenant-a.key)      # from base64
platformctl tenant barrier unseal tenant-a --key-file tenant-a.key
```

Two things to know:

**Do not type an unseal key as part of a command.** It lands in shell history and
in the process table. No flag of `unseal` takes the key itself.

**The daemon does not configure per-tenant barriers.** All four commands return
an error until it does: `init` and `unseal` say that the tenant barrier client is
not configured, `seal` and `status` say that the barrier is not supported. Check
`barrier status` before building a procedure around sealing.

---

## Rotating a tenant's DEK

The operation exists on the API only, not in the CLI
([api.md](api.md) §2). The daemon runs with per-tenant DEKs off, so both the
rotation and the status call answer *"DEK isolation is not enabled"*.

---

## Troubleshooting

**Tenant creation fails.**
Creation removes what it had already made, so nothing is left half-built. Fix the
cause the message names and try again.

**A state change is refused on a tenant that looks fine.**
The tenant's state does not allow it. From `deleting` the only step is `deleted`:
run `delete` again. After a daemon restart the tenant is in the state `created`,
where `suspend` and `resume` are refused.

**A request is refused as over quota.**
`quotas get --output json` shows the limits. A limit of `0` admits nothing, and the
table prints it as `unlimited`.

**A quota you set had no effect.**
Check the unit and confirm with `quotas get`, which reads the stored limits. They
survive a daemon restart, but `show` and `quotas check` see them again only after
the next `quotas set`.

**Every call says the service is unavailable.**
The tenant service is not running in the daemon.

---

## One thing to be aware of

**Init, seal and unseal of a per-tenant barrier** are key-custody operations. They
need `tenant:write`, the same grant as tenant
create and update, so treat a `tenant:write` holder as a tenancy administrator
of its own tenant; only the system tenant reaches another tenant's barrier.
See [api.md](api.md) §7.

---

## Where to go next

- [cli.md](cli.md) — every verb and flag
- [api.md](api.md) — every capability on every transport, and the gaps
- [architecture.md](architecture.md) — how tenancy fits together
- [`docs/sdn/`](../sdn/) · [`docs/compute/`](../compute/) · [`docs/iam/`](../iam/)
