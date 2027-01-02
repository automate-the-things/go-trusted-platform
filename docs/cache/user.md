# Cache — Using It

> **Status: NORMATIVE** · Scope: `platformctl cache` and the cache API on a running node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## What this is

The cache service reports on the data plane's cache, changes its settings and
drops entries. It does not store or read values of your own.

---

## Availability

The go-quicbaas SDK version `platformd` is built with has no cache operation that
completes on any data plane:

| `quicbaas.transport` | A valid request |
|---|---|
| `embedded` (default) | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `unix`, `grpc`, `rest`, `quic` | Fails in the SDK client |

No setting enables it. The commands below, the API and their checks are in place;
an invalid request is refused with `INVALID_ARGUMENT` on every node.

---

## Prerequisites

- A running `platformd`, with its barrier unsealed if it has one.
- A `platformctl` context that points at it
  ([../daemon/user.md](../daemon/user.md#first-contact)).
- A user with the scopes you need: `cache:read`, `cache:write` or `cache:delete`.

---

## Commands

| To | Command | Scope |
|---|---|---|
| See hits, misses, size and evictions | `platformctl cache stats` | `cache:read` |
| See them for one entity type | `platformctl cache stats --entity-type users` | `cache:read` |
| See the settings | `platformctl cache config get` | `cache:read` |
| Change a setting | `platformctl cache config set --l1-ttl 5m` | `cache:write` |
| Drop one entity type | `platformctl cache clear --entity-type users` | `cache:delete` |
| Drop everything | `platformctl cache clear --all` | `cache:delete` |

`config set` takes `--l1-size` (entries), `--l1-ttl` and `--cleanup-interval`
(durations such as `5m`). Give at least one. Only the settings you give are
sent, and none may be negative.

`clear` needs exactly one of `--entity-type` and `--all`. It does not ask for
confirmation.

---

## Reading the reply

| Field | Meaning |
|---|---|
| `hit_rate` | Share of lookups answered from the cache, from 0 to 1 |
| `size`, `max_size` | Entries held, and the most it may hold |
| `hits`, `misses`, `evictions` | Counters |
| `l1_size`, `l1_ttl_ms`, `cleanup_interval_ms`, `enabled` | The settings; times are in milliseconds |
| `entries_cleared` | How many entries `clear` dropped |

Add `-o json` or `-o yaml` for a form a script can read.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `UNAVAILABLE`, `cache is not served by the go-quicbaas SDK on this node` | See [Availability](#availability) | Nothing to change on the node |
| `INVALID_ARGUMENT` on `entity_type` | Both or neither of an entity type and all were sent | Send exactly one |
| `INVALID_ARGUMENT`, `set at least one field` | An update with no setting | Send at least one setting |
| `PERMISSION_DENIED` | The user lacks the scope | Ask an administrator for the scope in the table above |
| `INTERNAL`, `cache ... failed` | The SDK client could not complete the call | See [Availability](#availability) |

---

## Where to go next

- [engineering.md](engineering.md): layers, validation, errors and tests
- [../sdk/cli.md](../sdk/cli.md): every command and flag
- [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd): REST routes, QUIC opcodes, MCP tools and scopes
