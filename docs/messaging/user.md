# Messaging — Using It

> **Status: NORMATIVE** · Scope: `platformctl messaging` and the messaging API on a running node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [engineering.md](engineering.md) · [user.md](user.md).

---

## What this is

Messaging has named **channels**. A publisher sends a message to a channel, and
each subscriber of that channel gets it.

`platformd` manages channels and publishes messages. It does not offer
subscribing: a program that receives messages connects to the data plane with
the side-client ([../sdk/user.md](../sdk/user.md)).

---

## Availability

| `quicbaas.transport` | A valid request |
|---|---|
| `rest`, `quic` | Answered by the remote server, except `messaging dedup-stats` |
| `embedded` (default) | `UNAVAILABLE`, reason `SERVICE_NOT_CONFIGURED` |
| `unix`, `grpc` | Fails in the SDK client |

`messaging dedup-stats` is not answered on any of them.

---

## Prerequisites

- A running `platformd`, with its barrier unsealed if it has one.
- A `platformctl` context that points at it
  ([../daemon/user.md](../daemon/user.md#first-contact)).
- A user with the scopes you need: `messaging:read`, `messaging:write` or `messaging:delete`.
- `quicbaas.transport` set to `rest` or `quic`, and `quicbaas.address` set to the
  remote server. The remote server's own access rules apply to the call.

---

## The first run

Create a channel, publish to it, look at it and remove it:

```bash
platformctl messaging channel create events
platformctl messaging publish events '{"kind":"rotated"}'
platformctl messaging channel stats events
platformctl messaging channel delete events
```

`delete` does not ask for confirmation.

---

## Common tasks

### Choose a channel's settings

| Flag of `channel create` | Sets |
|---|---|
| `--codec` | The default codec: `json`, `msgpack` or `protobuf` |
| `--persistent` | Keep the channel across restarts |
| `--max-history` | Messages kept for replay |
| `--buffer-size` | Delivery buffer of each subscriber |
| `--max-subscribers` | The most subscribers the channel accepts |
| `--ttl` | How long a message lives, in whole seconds |

None may be negative. No command changes a channel; delete it and create it
again. The reply does not show the subscriber limit.

### Publish a message

The payload is one argument on the command line. A payload that is valid JSON
arrives as that JSON. Any other payload arrives as a JSON string that holds it
in base64, so the receiver must decode it.

| Flag of `publish` | Sets |
|---|---|
| `--message-id` | The message's ID; the service assigns one without it |
| `--dedup-key` | A key that collapses repeats, if the remote server has deduplication on |
| `--codec` | This message's codec, instead of the channel's |
| `--metadata key=value` | Metadata; repeatable |

A successful reply means the remote server accepted the message, not that a
subscriber received it.

### See what is there

| To | Command |
|---|---|
| List channels | `platformctl messaging channel list` |
| See one channel | `platformctl messaging channel get events` |
| See one channel's counters | `platformctl messaging channel stats events` |
| See the counters of the whole service | `platformctl messaging stats` |

`messages_in_history` in the channel counters is always 0; the remote server's
reply does not carry it.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `UNAVAILABLE`, `messaging is not served by the go-quicbaas SDK on this node` | The data plane is `embedded` | See [Availability](#availability) |
| `INVALID_ARGUMENT`, `must be json, msgpack or protobuf` | An unknown codec | Use one of the three |
| `INVALID_ARGUMENT` from `dedup-stats` | See [Availability](#availability) | Use `messaging stats` and read `dedup_hits` |
| `PERMISSION_DENIED` | The user, or the node at the remote server, lacks the permission | Check the user's scope, then the remote server's access rules |
| `INTERNAL`, `messaging ... failed` | The SDK client could not complete the call | Check `quicbaas.transport` and `quicbaas.address` |

---

## Where to go next

- [engineering.md](engineering.md): layers, validation, errors and tests
- [../sdk/cli.md](../sdk/cli.md): every command and flag
- [../sdk/api.md](../sdk/api.md#35-application-services-on-platformd): REST routes, QUIC opcodes, MCP tools and scopes
