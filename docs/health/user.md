# Component Health — Using It

> **Status: NORMATIVE** · Scope: `pkg/health/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## What this is

The platform runs many subsystems in one process. Health tells you **which one**
is unhappy, not merely whether the process is alive.

Every subsystem reports one of four states:

| State | Means |
|---|---|
| `healthy` | Working |
| `degraded` | Running, but reporting a problem — a certificate near expiry, a clock that has not converged |
| `unhealthy` | Not working |
| `unknown` | Its probe did not answer in time. Not the same as broken |

The platform's overall state is the worst thing it found, with one exception:
**a mix of `unknown` and `healthy` reports `healthy`.** One slow probe does not
condemn a node whose other components answered. When nothing answered in time the
overall state is `unknown`.

---

## Prerequisites

A running `platformd` you can reach, and a `platformctl` context pointing at it.
No configuration is needed to turn health on — the daemon registers its checkers
at startup and there is nothing to enable.

---

## The first thing to run

```bash
platformctl health
```

That gives you the verdict, and names every component that is not healthy:

```
Overall Health: DEGRADED

[WARNING] ntp: DEGRADED — time-unsynced

[INFO] Run with --detailed for every component.
```

For the full table, healthy components included:

```bash
platformctl health --detailed
```

```
Overall Health: DEGRADED

Component Health:

COMPONENT  STATUS    MESSAGE
ca         HEALTHY   CA service is healthy
kms        HEALTHY   KMS service is healthy
ntp        DEGRADED  time-unsynced
quic       HEALTHY   QUIC server is healthy
rest       HEALTHY   REST server is healthy
```

**Component names need the Unix, gRPC or embedded transport.** With
`--transport rest`, `quic` or `mcp` the command prints the overall state only.

---

## Getting the detail behind a message

`--detailed` shows the message. It does **not** show the diagnostic fields —
stratum, certificate expiry date, listen address, connection counts. Checkers
record them, but no transport carries them ([api.md](api.md) §5); the message is
the most any endpoint returns.

The HTTP endpoints return the same per-component messages. On the daemon's
own listener:

```bash
curl -s https://platform.example.com/api/v1/health | jq .
```

With `--enable-mtls` that listener requires a client certificate: add `--cert`
and `--key`. On the web/dashboard listener the breakdown **requires a token whose
user holds the role `admin`**:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  https://platform.example.com/api/v1/platform/health | jq .payload.health
```

The two return **different shapes**. `/api/v1/health` gives you
`{status, components[]}`; `/api/v1/platform/health` gives you
`{code, error, success, payload}`, with
`{health: {healthy, status, message, services[]}}` as the payload. Both are current; pick one
and stay with it.

Both always answer HTTP `200`: read the state from the body, not from the status
code. `/api/v1/health` checks no permission. The load-balancer probes below
name no component at all — see
[`docs/auth/architecture.md`](../auth/architecture.md) §6c for the full public
set and the reason attached to each entry.

---

## Which components you will see

The list depends on what the node runs — a checker is only registered when its
subsystem is wired.

| Component | Goes degraded when | Goes unhealthy when |
|---|---|---|
| `ca` | Configured but not fully initialised; root certificate expires within 30 days or is not yet valid; the trusted root is missing or cannot be read; the intermediate cannot be read | Not initialised at all; root or intermediate certificate has expired |
| `ntp` | The clock is not synchronised, a large correction was seen, or an advertised NTS server name cannot be used | The time service's status cannot be read |
| `sdn` | The OVS client is not initialised | — |
| `sdn-addressing` | A configured bridge address was refused because another host already answers for it, or was assigned without a duplicate-address probe | — |
| `kms`, `iam`, `tenant` | — | The service is not running |
| `quic`, `rest`, `mcp` | — | The server is not running |

The two worth setting an alert on are **`ca` degraded** and **`ntp` degraded**.
Both are advance warnings: certificates under an expired root no longer verify,
and certificate and token checks on a node with a wrong clock can fail without
naming the clock. See [`docs/ntp/user.md`](../ntp/user.md).

---

## Wiring health into a load balancer

Three unversioned probes answer on both the daemon's REST listener and the
webservice port, without a credential:

```
GET https://platform.example.com/health/live    # liveness: restart the node if this fails
GET https://platform.example.com/health/ready   # readiness: take it out of rotation if this fails
GET https://platform.example.com/health         # aggregate: nothing degraded or unhealthy
```

**The status code is the verdict.** Each answers `200` when the probe passes
and `503` when it does not, so a load balancer that keys on the status code
does the right thing. The body says the same thing in JSON, for example
`{"ready": false, "status": "HEALTH_STATUS_UNHEALTHY", "timestamp": "…"}`.

**Use `/health/ready` for rotation, not `/health`.** Readiness fails only when a
component is unhealthy. `/health` fails while any component is merely
degraded — an NTP source lost, say — and would pull a working node.

**The probes name no component.** For the breakdown, use
`/api/v1/platform/health` with an admin credential, or
`platformctl health --detailed`.

---

## Checking health from an AI/MCP client

Three tools, none of which require a permission. Each answers what the
matching REST probe does:

| Tool | Returns |
|---|---|
| `platform_health` | The aggregate status, with no components |
| `platform_liveness` | `alive: true` — it reads nothing; an answer is the proof |
| `platform_readiness` | `ready`, and the overall status: ready unless a component is unhealthy |

---

## Troubleshooting

**`platformctl health` exits 0 but the platform is unhealthy.**
The exit code does not tell you the state; the command fails only when it cannot
reach the node. Parse the output instead:

```bash
test "$(platformctl --output json health | jq -r .status)" = "HEALTHY"
```

**Health says healthy but a subsystem is clearly broken.**
Check that the subsystem has a checker at all — the component list only contains
subsystems that registered one. If a name you expect is missing from
`--detailed`, either the service was not wired on this node, or its registration
failed. A failed registration is logged at warn with
`Failed to register <name> health checker`; the daemon does not abort for it.

**Everything says healthy and the component list is empty.**
First check the transport: REST `/health`, QUIC and MCP never name components.
On the others the list should not be empty. If it is, the health registry is not
wired into the surface you queried. That path reports healthy by construction — it is not evidence of anything. Confirm the component
list is non-empty before trusting a green answer. Two surfaces differ: gRPC
`GetHealth` (and so `platformctl health`) falls back to listing the daemon's
managed services by state, and the MCP health tools return a "service not
available" error instead of an answer ([api.md](api.md) §6).

**A component reports `unknown` with "health check timed out".**
Its probe did not answer within the registry's 30-second budget. This usually
means the subsystem is blocked on something external — a device, a socket, a
remote service. The other components' results in the same response are still
valid; the timeout is isolated to the one component.

**`ntp` is degraded with `time-unsynced`.**
The node's clock cannot be trusted. Do not ignore this: certificate validity,
attestation freshness and token expiry all depend on it.
[`docs/ntp/user.md`](../ntp/user.md) has the recovery path.

**`ca` is degraded with "Root certificate expires soon".**
Fewer than 30 days remain on the CA root. Plan the rotation now; the component
goes `unhealthy` the moment it actually expires.

**`sdn` is degraded with "OVS client not initialized".**
SDN connects to Open vSwitch on first use, so this node has not connected yet.
See [`docs/sdn/`](../sdn/).

**A gRPC load balancer says the node is not serving, but `platformctl health`
says healthy.**
Load balancers speak `grpc.health.v1`, which answers from the same component
registry: `NOT_SERVING` only when the overall status is unhealthy, `SERVING`
otherwise, degraded included. It answers one overall verdict for the empty
service name; asking for a named service gets `NOT_FOUND`, because no service
names are registered. So check the load balancer is probing with an empty
service name, and that it reached this node —
[architecture.md](architecture.md) §6.

---

## Where to go next

- [cli.md](cli.md) — every flag on `platformctl health`
- [api.md](api.md) — every capability on every transport, including what is missing
- [architecture.md](architecture.md) — why parallel, why four states, how `grpc.health.v1` reads the registry
- [`docs/daemon/`](../daemon/) — service lifecycle, metrics, logs
- [`docs/ntp/`](../ntp/) — the `ntp` component in depth
