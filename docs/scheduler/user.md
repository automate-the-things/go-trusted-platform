# Scheduler — Using It

> **Status: NORMATIVE** · Scope: `platformctl scheduler` and the scheduler API on a running node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## What this is

The scheduler service manages jobs that the data plane runs: once, after a
delay, or on a cron schedule. A job names a **handler**, a function registered
on the data plane, and may carry a payload for it.

---

## Availability

The go-quicbaas SDK version `platformd` is built with has no scheduler operation that
completes on any data plane:

| `quicbaas.transport` | A valid request |
|---|---|
| `embedded` (default) | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `unix`, `grpc`, `rest`, `quic` | Fails in the SDK client |

No setting enables it. The commands below, the API and their checks are in place;
an invalid request is refused with `INVALID_ARGUMENT` on every node.

**With `rest` or `quic`, a failed `create` may still have reached the remote
server.** Look for the job there before you send it again.

---

## Prerequisites

- A running `platformd`, with its barrier unsealed if it has one.
- A `platformctl` context that points at it
  ([../daemon/user.md](../daemon/user.md#first-contact)).
- A user with the scopes you need: `scheduler:read`, `scheduler:write` or `scheduler:delete`.

---

## Kinds of job

| `--type` | Runs | Also give |
|---|---|---|
| `one-shot` | Once, at `--execute-at`, or now without it | nothing |
| `delayed` | Once, `--delay` after it is created | `--delay`, more than zero |
| `recurring` | On every match of a cron expression | `--schedule` |

```bash
platformctl scheduler create nightly --type recurring --handler backup \
  --schedule "0 2 * * *" --tag team=storage
```

`--execute-at` takes an RFC 3339 time. The reply gives the job's ID and its next
run. The ID is a decimal number; every other command takes it.

Without `--owner-type` the system owns the job. Without `--node-affinity` it
runs on the Raft leader.

---

## Commands

| To | Command | Scope |
|---|---|---|
| Create a job | `platformctl scheduler create NAME --type TYPE` | `scheduler:write` |
| List jobs | `platformctl scheduler list --status pending` | `scheduler:read` |
| See one job | `platformctl scheduler get 42` | `scheduler:read` |
| Change a job | `platformctl scheduler update 42 --schedule "0 3 * * *"` | `scheduler:write` |
| Run it now | `platformctl scheduler trigger 42` | `scheduler:write` |
| Hold it, and let it go on | `platformctl scheduler pause 42`, `resume 42` | `scheduler:write` |
| Stop it for good | `platformctl scheduler cancel 42 --reason "replaced"` | `scheduler:write` |
| Remove it | `platformctl scheduler delete 42` | `scheduler:delete` |
| See its runs | `platformctl scheduler history 42 --since 2030-01-01T00:00:00Z` | `scheduler:read` |
| See the scheduler's health and counts | `platformctl scheduler status` | `scheduler:read` |

`update` sends only the settings that are not empty or zero, so it cannot set a
field back to empty or zero.

`delete` and `cancel` do not ask for confirmation.

A job is `pending`, `running`, `completed`, `failed`, `paused` or `canceled`.
`list` and `history` filter on these with `--status`.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `UNAVAILABLE`, `scheduler is not served by the go-quicbaas SDK on this node` | See [Availability](#availability) | Nothing to change on the node |
| `INVALID_ARGUMENT`, `a recurring job needs a cron schedule` | `--schedule` is missing | Add it |
| `INVALID_ARGUMENT`, `a delayed job needs a positive delay` | `--delay` is missing or zero | Add it |
| `INVALID_ARGUMENT` on `job_id` | The ID is not a decimal number | Use the ID from `create` or `list` |
| `INVALID_ARGUMENT`, `is before start_time` | `--until` is before `--since` | Swap them |
| `PERMISSION_DENIED` | The user lacks the scope | Ask an administrator for the scope in the table above |
| `INTERNAL`, `scheduler ... failed` | The SDK client could not complete the call | See [Availability](#availability) |

---

## Where to go next

- [engineering.md](engineering.md): layers, validation, errors and tests
- [../sdk/cli.md](../sdk/cli.md): every command and flag
- [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd): REST routes, QUIC opcodes, MCP tools and scopes
