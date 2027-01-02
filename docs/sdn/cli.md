# SDN — CLI

> **Status: NORMATIVE** · Scope: `platformctl sdn`, `platformctl switch` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

---

## 1. Command groups

```
platformctl sdn        Software-defined networking
platformctl switch     Physical switch management
```

`platformctl sdn` has nine subgroups. **Two of them belong to the edge gateway,
not to SDN proper**, and are documented in [`docs/gateway/cli.md`](../gateway/cli.md):

| Subgroup | Feature |
|---|---|
| `bridge`, `port`, `flow`, `vlan`, `policy`, `zone` | SDN — this document |
| `overlay` | SDN — this document (§8) |
| `gateway` (with `lb`, `nat64`, `perf` beneath it), `ipam` | Edge gateway — [`docs/gateway/`](../gateway/) |

`platformctl sdn topology` is a command of its own beside the subgroups ([below](#platformctl-sdn-topology)).

**There is no top-level `platformctl gateway` command.** The gateway CLI lives
under `platformctl sdn gateway`. `pkg/cli/commands/root.go` registers `sdn`,
`proxy` and `switch` as top-level groups; `gateway` is not among them.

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

Every verb below needs a reachable daemon. `--transport embedded` runs the
services in-process — except for `platformctl switch`, whose client
(`sdk/go/services/switch`) speaks REST only; the embedded route exists for the
SDK's `Client.Switch()` ([api.md](api.md) §7).

---

## 2. `platformctl sdn bridge`

| Verb | Positional | Purpose |
|---|---|---|
| `create` | — | Create a new bridge |
| `get` | `<bridge-id>` | Bridge details |
| `list` | — | List bridges |
| `delete` | `<bridge-id>` | Delete a bridge |

**`create`**

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--id` | string | | **yes** | A label; not used by the daemon |
| `--name` | string | | **yes** | Bridge name in Open vSwitch |
| `--type` | string | | **yes** | `ovs`, `linux`, `vxlan`; the daemon creates an Open vSwitch bridge for every type |
| `--description` | string | | | Not used by the daemon |
| `--datapath-id` | string | | | Not used by the daemon |
| `--fail-mode` | string | | | `secure` or `standalone` |
| `--stp` | bool | `false` | | Not used by the daemon |
| `--rstp` | bool | `false` | | Not used by the daemon |
| `--mtu` | int | `0` | | Recorded and reported; not set on the bridge |

Every later command names the bridge by its name or by the UUID Open vSwitch
gave it.

**`--fail-mode secure` is the one to choose on a trusted network.** `standalone`
makes the bridge fall back to normal L2 forwarding when the controller is
unreachable, which is exactly the moment you do not want unmanaged forwarding.

**`list`**: `--type` (`ovs`/`linux`/`vxlan`), `--status` (`up`/`down`/`error`),
`--limit` int, `--cursor` string. The daemon applies none of them: it returns
every bridge.

**`delete`**: `--force` (delete even with ports attached), `--delete-ports`
(the same effect as `--force`), `--delete-flows` (not used: the flows go with
the bridge).

```bash
platformctl sdn bridge create --id br-tenant-a --name br-tenant-a \
    --type ovs --fail-mode secure
platformctl sdn bridge list
platformctl sdn bridge delete br-tenant-a --force
```

---

## 3. `platformctl sdn port`

Every verb requires `--bridge <bridge-id>`: the bridge's name or UUID.
`<port-id>` is the port's name or UUID.

| Verb | Positional | Purpose |
|---|---|---|
| `add` | — | Add a port to a bridge |
| `delete` | `<port-id>` | Remove a port |
| `state` | `<port-id>` | Get port state |
| `set-state` | `<port-id>` | Set port state |
| `stats` | `<port-id>` | Port statistics |

**`add`**

| Flag | Type | Required | Meaning |
|---|---|---|---|
| `--bridge` | string | **yes** | Bridge ID |
| `--id` | string | **yes** | A label; not used by the daemon |
| `--name` | string | **yes** | Port name |
| `--type` | string | **yes** | `internal`, `physical`, `tap`, `veth`, `vxlan`, `gre`. `tap` creates the TAP device; `physical` and `veth` attach the kernel device that has the port's name |
| `--tag` | int | | VLAN tag for access ports |
| `--interface` | string | | Not used by the daemon |
| `--mac` | string | | Not used by the daemon |
| `--mtu` | int | | MTU of a `tap` port; not used for the other types |
| `--admin-state` | string | | `up` or `down`; not used by the daemon on `add`. Use `set-state` |

**`set-state`**

| Flag | Type | Required | Meaning |
|---|---|---|---|
| `--bridge` | string | **yes** | Bridge ID |
| `--admin-state` | string | **yes** | `up` or `down` |
| `--ingress-rate` | uint | | Ingress policing rate in bps, a whole multiple of 1000; `0` leaves policing unchanged |
| `--ingress-burst` | uint | | Ingress policing burst in bits, a whole multiple of 1000; needs `--ingress-rate` |
| `--egress-rate` | uint | | Egress shaping rate in bps; `0` leaves shaping unchanged |
| `--egress-burst` | uint | | Egress shaping burst in bits; needs `--egress-rate` |

Only a caller of the system tenant, or a caller on the local socket, may set
port state.

**Administrative state is not authentication state.** `--admin-state up|down`
controls whether the port is administratively enabled. The eight-value
authentication state machine (`unconnected`, `provisioning`, `enrolled`,
`unauthorized`, `authenticating`, `authorized`, `quarantined`, `blocked`) is a
separate axis, described in [engineering.md](engineering.md) §2. This flag does
not change it.

```bash
platformctl sdn port add --bridge br-tenant-a --id vnet0 --name vnet0 \
    --type tap --tag 120
platformctl sdn port state vnet0 --bridge br-tenant-a
platformctl sdn port stats vnet0 --bridge br-tenant-a --output json
```

---

## 4. `platformctl sdn flow`

| Verb | Positional | Purpose |
|---|---|---|
| `add` | — | Add a flow rule |
| `delete` | `<flow-id>` | Delete a flow rule |
| `list` | — | List flow rules |

**`add`** — `--bridge`, `--id`, `--table` and `--priority` are required.

| Flag | Type | Meaning |
|---|---|---|
| `--bridge` | string | Bridge ID (required) |
| `--id` | string | A label for the flow, recorded in its metadata (required) |
| `--table` | int | Flow table: `0`, `1`, `2` or `3` (required). See the table numbers below |
| `--priority` | int | Flow priority (required) |
| `--in-port` | int | Match input port |
| `--dl-src`, `--dl-dst` | string | Match source / destination MAC |
| `--dl-type` | int | Match ethertype |
| `--nw-src`, `--nw-dst` | string | Match source / destination IP |
| `--action` | string slice | Action type; repeatable: `output`, `normal`, `flood`, `drop`, `set_vlan`, `strip_vlan`, `set_field`, `goto_table`, `controller` |
| `--action-port` | int | Output port for the action |

**Table numbers.** `--table N` is Open vSwitch table N, for `0` to `3`: `flow
list` and `ovs-ofctl dump-flows` show the same number. `255` is refused, because
OpenFlow reads table 255 as every table; use `--action drop` to drop traffic.
`platformctl` refuses any other number, names the valid ones and sends nothing.

**If you used the old numbers.** Earlier versions installed `--table 0`, `1`,
`2` and `3` in Open vSwitch tables 1, 2, 3 and 4. To reach the same switch table
now, add one to the number you gave: `--table 0` becomes `--table 1`, `1`
becomes `2`, and `2` becomes `3`. Switch table 4, the old `--table 3`, can no
longer be named. Traffic enters the switch at table 0, so a flow you meant for
the first table keeps `--table 0` and needs no extra rule to reach it. A flow
added by an earlier version stays in the table it was installed in: delete it by
its ID and add it again.

**Actions.** `output` without `--action-port`, `normal` and `flood` all become
the Open vSwitch `NORMAL` action. The CLI has no flag for a VLAN ID, a field and
value, or a target table: the daemon refuses `set_field` and `goto_table`, and
`set_vlan` sets VLAN 0. Send those actions through the API ([api.md](api.md)).

**`list`**: `--bridge` (required), `--table` (default `-1`), `--limit`,
`--cursor`. `--table` takes `0` to `3`, `255` for the drop table, or `-1` for
every table; `platformctl` refuses any other number and sends nothing. The daemon
applies only `--bridge`: it returns every flow of the bridge.

**A flow's ID is its cookie.** `add` returns it as `flow-0x<cookie>` (the
platform stamps every flow it adds with a fresh cookie), `list` reports the
same ID, and `delete <flow-id>` acts on exactly the flow carrying that cookie.
The `--id` label is not an ID: an argument that is not `flow-<cookie>` is
refused. So is the ID of a flow that a policy installed: that flow goes with its
policy.

```bash
platformctl sdn flow add --bridge br-tenant-a --id f-drop-all \
    --table 0 --priority 1 --action drop
platformctl sdn flow list --bridge br-tenant-a
```

---

## 5. `platformctl sdn vlan`

| Verb | Positional | Flags |
|---|---|---|
| `create` | — | `--id` int **1–4094** (required), `--name` (required), `--description` (not stored), `--bridge` (repeatable; the daemon refuses a request without one and uses the first) |
| `delete` | `<vlan-id>` | `--bridge` (the daemon refuses a request without it) |
| `list` | — | `--bridge` (the daemon refuses a request without it), `--limit` and `--cursor` (not applied) |

`--bridge` is a repeatable string slice on `create` and a single string on
`delete` and `list`.

`create` records the VLAN in the daemon's memory. It tags no port: use
`sdn port add --tag`. The record is lost when the daemon restarts. At start the
daemon records the VLAN of every zone on the bridge named by `sdn.ovs.bridge`,
so `list` shows those too.

```bash
platformctl sdn vlan create --id 120 --name tenant-a --bridge br-tenant-a
platformctl sdn vlan list --bridge br-tenant-a
```

---

## 6. `platformctl sdn policy`

| Verb | Positional | Purpose |
|---|---|---|
| `apply` | — | Apply a network policy |
| `get` | `<policy-id>` | Policy details |
| `list` | — | List policies |

**`apply`**

| Flag | Type | Required | Meaning |
|---|---|---|---|
| `--id` | string | **yes** | Policy ID |
| `--name` | string | **yes** | Policy name |
| `--type` | string | **yes** | `acl`, `qos`, `nat`, `firewall`, `routing` |
| `--priority` | int | **yes** | Policy priority |
| `--bridge` | string | **yes** | Bridge to apply to |
| `--description` | string | | Free text |
| `--enabled` | bool | | Enable immediately (default `false`) |

**`--enabled` defaults to `false`.** The daemon installs the rules of an enabled
policy on its target bridge. It stores a policy without `--enabled` as
`inactive` and removes the flows that an earlier apply of the same ID installed.

**`policy apply` has no flag for rules**, so a policy applied from the CLI
installs no flows. Rules arrive through the API's `rules` field. Applying an ID
again replaces the whole policy: `policy apply` on a policy that has rules
removes the rules and their flows.

A policy name is unique: the daemon refuses a second ID with the same name. The
bridge must exist. The daemon stores policies in `sdn/policies.json` under its
platform directory; they survive a restart.

**`list`**: `--type` and `--target` filter; `--limit` and `--cursor` are not
applied.

```bash
platformctl sdn policy apply --id acl-tenant-a --name tenant-a-acl \
    --type acl --priority 100 --bridge br-tenant-a --enabled
```

---

## 7. `platformctl sdn zone`

Zones are the underlay VLANs of an environment
([reference network](../architecture/reference-network.md)): nine built-ins at
fixed offsets (transit, fabric, management, hypervisor, quarantine,
provisioning, control-plane, storage, backup) and owner-defined zones at
offsets 9–99. Overlays (`platform`, `tenant`, `public`) are not zones.

| Verb | Purpose |
|---|---|
| `list` | List zones in offset order with their derived VLAN and subnets; `--lifecycle-role` filters (`provisioning`, `quarantine`) |
| `create` | Create an owner-defined zone |
| `update` | Tune a built-in zone's policy or replace an owner-defined zone |
| `delete` | Delete an owner-defined zone, or omit an optional built-in (`--name`, required). `fabric`, `provisioning`, `quarantine` and `control-plane` cannot be omitted |

**`create` / `update`** share flags:

| Flag | Type | Meaning |
|---|---|---|
| `--name` | string | Zone name (required); not `platform`, `tenant`, `public` or `trusted` |
| `--offset` | uint8 | Owner-defined zones: 9–99. A built-in's offset is fixed |
| `--port-class` | string, repeatable | Owner-defined zones: `gateway` and/or `hypervisor`. Fixed for built-ins |
| `--internet-ingress` | bool | Zone accepts internet ingress traffic |
| `--isolate-from` | string, repeatable | Zone this zone never sends to |
| `--allow-to` | string, repeatable | Allowed path: `zone` or `zone:service[,service...]` |
| `--service` | string, repeatable | Service permitted inside the zone |
| `--isolate` | bool | Deny everything except the `--allow-to` paths |
| `--oob` | bool | Built-in `management` only |
| `--lifecycle-role` | string | Built-in `provisioning` and `quarantine` only |
| `--reason`, `--approved-by` | string | `privileged_access`: required together for an `--allow-to` path into `control-plane` or `management` beyond the reference defaults; the daemon audits it |

The flags of `update` replace the zone's policy as a whole. Every accepted
change prints `restart_required`: the network plan is derived when the
daemon starts. A malformed `--allow-to` or a half-set `--reason` /
`--approved-by` is refused before the CLI connects.

A network is a zone: each zone has one network, derived from the environment.

```bash
platformctl sdn zone list --lifecycle-role quarantine
platformctl sdn zone create --name lab --offset 9 --port-class hypervisor --isolate
platformctl sdn zone create --name lab-dns --offset 10 --port-class gateway \
  --allow-to control-plane:dns --reason "lab resolver" --approved-by owner
platformctl sdn zone update --name storage --isolate --allow-to storage:nvme-tcp
platformctl sdn zone delete --name lab
```

### `platformctl sdn topology`

Shows the network as it is built: every host of the cluster, its bridges and
their ports, and the links between bridges and between hosts. It reads every page
of the `GetNetworkTopology` call and needs `sdn:read`.

| Flag | Type | Meaning |
|---|---|---|
| `--host` | string | Show one host, by its id: its bridges, its ports and the links with an end on it. A host that is not in the network is an error |

The table output has four tables:

| Table | Columns |
|---|---|
| Hosts | `HOST`, `NAME`, `STATE`, `READ AT` |
| Bridges | `HOST`, `BRIDGE`, `PORTS`, `FLOWS` |
| Ports | `HOST`, `BRIDGE`, `PORT`, `TYPE`, `STATE`, `VLAN`, `KIND`, `INSTANCE`, `TENANT` |
| Links | `LINK`, `SEGMENT`, `STATE`, `END A`, `END B` |

A cell with no value is `-`. An end is `host/bridge/port`, with a tunnel's address
in brackets behind it; a part that is not known is `?`. A host whose record is more than 90 seconds old has the
state `not_answering` and is shown with what it last had; `READ AT` says when that
was, or `never`. `-o json` and `-o yaml` print the whole answer.

A caller of a tenant sees only its own ports, with their bridges and hosts:
`NAME`, `PORTS`, `FLOWS` and the addresses are `-` or left out
([api.md](api.md#network-topology)).

```bash
platformctl sdn topology
platformctl sdn topology --host 2 -o json
```

---

## 8. `platformctl sdn overlay`

VXLAN/EVPN overlay inspection and VNI management.

| Path | Purpose |
|---|---|
| `overlay status` | Overlay controller status |
| `overlay vtep list` / `get <node-id>` | VXLAN tunnel endpoints |
| `overlay vni list` / `create` / `delete <vni>` | Virtual network identifiers |
| `overlay tunnel list` | Tunnels |
| `overlay mac list` / `forget <mac>` | Remote MAC table |

| Command | Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|---|
| `vni create` | `--vni` | uint32 | | **yes** | VXLAN network identifier |
| `vni create` | `--vlan` | uint16 | | **yes** | VLAN mapped to the VNI |
| `vni create` | `--name` | string | | | Accepted, not stored |
| `tunnel list` | `--vni` | uint32 | `0` (all) | | Show one VNI |
| `mac list` | `--vni` | uint32 | `0` (all) | | Show one VNI |
| `mac forget` | `--vni` | uint32 | | **yes** | VNI the MAC was learned on |

```bash
platformctl sdn overlay status
platformctl sdn overlay vni create --vni 10120 --vlan 120
platformctl sdn overlay vni delete 10120
```

On platformd the overlay controller holds the local VTEP and the VNIs only:
nothing feeds it remote VTEPs, tunnels or learned MACs, so `tunnel list` and
`mac list` print nothing and `mac forget` answers not found. The remote VTEPs
and MACs EVPN delivers are the gateway's, read with
`platformctl sdn gateway overlay vteps` and `platformctl sdn gateway snapshot`
([overlay/operations.md](overlay/operations.md)).

---

## 9. `platformctl switch`

Physical switch management. There are five verbs, one for each `SwitchService`
RPC. None takes a positional argument.

| Verb | Purpose |
|---|---|
| `list-ports` | List the switch's ports |
| `port-status` | Status of one port |
| `set-vlan` | Put an access port on a VLAN |
| `enable-port` | Enable a port |
| `disable-port` | Disable a port |

| Flag | Type | Verbs | Required | Meaning |
|---|---|---|---|---|
| `--server-url` | string | all | **yes** | platformd REST API URL |
| `--switch` | string | all | **yes** | Switch name |
| `--port` | string | all but `list-ports` | **yes** | Port name, for example `Eth1/3` |
| `--vlan` | int, 1–4094 | `set-vlan` | **yes** | Access VLAN |

The target is `--server-url`, not the global `--server` and `--transport`. The CA
and the client certificate come from the CLI context.

```bash
platformctl switch list-ports --server-url https://platform.example.com:8443 \
    --switch core-01
platformctl switch set-vlan --server-url https://platform.example.com:8443 \
    --switch core-01 --port Eth1/3 --vlan 200
```

Detail is in [`docs/switch/`](../switch/).
