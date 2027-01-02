# BGP Speaker — CLI

> **Status: NORMATIVE** · Scope: `pkg/sdn/bgp/` and the gatewayd services that run it · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

The BGP verbs live under `platformctl sdn gateway bgp`
(`newGatewayBGPCommand`, `pkg/cli/commands/sdn/gateway.go`). They call the
`platformd` gateway service over whichever transport the CLI is using. The
global connection flags are in [the daemon API reference](../../daemon/api.md).

> **On `platformd` these verbs reach no speaker.** `platformd` runs no BGP
> speaker, so every verb returns "BGP speaker not configured on this node" after its
> arguments are validated ([api.md §2](api.md#2-behaviour-on-main)). To see a
> gateway's real BGP state, use `gateway snapshot` (below).

## 1. `platformctl sdn gateway bgp`

| Verb | What it does | Flags |
|---|---|---|
| `status` | Speaker status | none |
| `peers` | List BGP peers | none |
| `announce` | Announce a prefix | `--prefix`, `--next-hop` |
| `withdraw` | Withdraw a prefix | `--prefix` |
| `routes` | List announced prefixes | none |

| Flag | Verb | Type | Default | Example |
|---|---|---|---|---|
| `--prefix` | `announce`, `withdraw` | string | none; required | `203.0.113.0/24` |
| `--next-hop` | `announce` | string | empty | `198.51.100.1` |

```bash
platformctl sdn gateway bgp status
platformctl sdn gateway bgp peers
platformctl sdn gateway bgp announce --prefix 203.0.113.0/24 --next-hop 198.51.100.1
platformctl sdn gateway bgp withdraw --prefix 203.0.113.0/24
platformctl sdn gateway bgp routes
```

`withdraw` works the same on every transport. Over REST the SDK sends the
prefix as the `prefix` query parameter, which is where the handler reads it
([api.md §1](api.md#1-the-six-transports)).

## 2. `platformctl sdn gateway snapshot`

`snapshot` (`newGatewaySnapshotCommand`,
`pkg/cli/commands/sdn/gateway_snapshot.go`) reads a gateway's live state. Its
BGP section holds the local ASN, the router ID, and each transit peer's state,
its received, accepted and sent prefix counts, and its BFD session
([engineering.md §9](engineering.md#9-observability)). The text output leaves the
section out when there are no peers to show. That also happens when
the speaker's process cannot be read; no output format gives the reason.

| Flag | Type | Default | Meaning | Example |
|---|---|---|---|---|
| `--gateway-id` | string | empty: the node's own gateway answers | Read the report the control plane holds for that gateway | `--gateway-id gw-east-1` |
| `--all` | bool | `false` | List every gateway that has reported | `--all` |

`--all` together with `--gateway-id` is refused with `ErrSnapshotArguments`.

```bash
platformctl sdn gateway snapshot
platformctl sdn gateway snapshot --gateway-id gw-east-1
platformctl sdn gateway snapshot --all
```

The snapshot covers the transit speaker only. The overlay EVPN speaker's
sessions are not in it.

The full `sdn gateway` command tree is in [gateway CLI](../../gateway/cli.md).
