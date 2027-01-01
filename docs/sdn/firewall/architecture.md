# Firewall Architecture

> **Status: REFERENCE** · Last verified: 2026-12-30
> How zone policy compiles to OVS conntrack flows.

The stateful firewall is a compiler and lifecycle manager for OVS
conntrack flows. Policy lives in the zone matrix (`pkg/sdn/zone`), flow
generation lives in `pkg/sdn/policy/zoneflows`
(`CompileStatefulMatrixRules`), and the service in
`pkg/sdn/gateway/services/firewall` installs, reconciles, and removes the
flows. Packets are filtered exclusively by the OVS datapath.

## Pipeline

The gateway's base pipeline (`BasePipelineRules` in
`pkg/sdn/gateway/pipeline.go`; the table numbers are in
`pkg/sdn/gateway/modes/overlay.go`) is `0 → 10 → 30`, where table 30 applies
the bridge's built-in L2 learning (`normal`). Tables 20 and 21 (firewall), 25
(NAT), 26, 28 and 29 (load balancer) and 27 (NAT64) are reserved for the
datapath services and are empty when they are disabled, except for the
pipeline's own miss in table 20. Tables 40 to 70 are filled only by the
overlay, which never runs beside the firewall, NAT or load balancer:

```
        table 0          table 10                 table 20               table 21
  ┌────────────┐   ┌────────────────┐      ┌─────────────────┐   ┌──────────────────────┐
  │  ingress   │──▶│  service gate  │─fw──▶│  conntrack gate │──▶│  conntrack verdict   │
  └────────────┘   │ (default→30;   │gate  │ ip: ct(zone=Z,  │   │ +inv → drop          │
                   │  fw diverts→20)│      │       table=21) │   │ +est/+rel → 30       │
                   └───────┬────────┘      │ miss → 30       │   │ +new: matrix verdict │
                           │(fw disabled)  │ nat diverts→25  │   │   allow: ct(commit)→30│
                           ▼               └─────────────────┘   │   deny:  drop        │
                    table 30 normal ◀────────────────────────────│ miss: default-policy │
                                                       ▲         └──────────────────────┘
                                          table 25 NAT ┘ ct(commit,nat(...))
```

### Table 0 — zone mark

| Priority | Match | Actions |
|----------|-------|---------|
| 1 | `dl_vlan=<zone VLAN>` | `load:<zone VLAN>->NXM_NX_PKT_MARK[],goto_table:10` (per zone) |
| 0 | (miss) | `goto_table:10` — the base pipeline's flow |

The firewall service writes the zone of a tagged frame into its packet mark
(`pkt_mark`, the kernel's `skb->mark`). The load covers all 32 bits, so
nothing of an earlier mark is left. The flow goes where the miss goes. Every
other flow of table 0 outranks it: a frame such a flow takes is not marked by
this one, and a drop there stands.

| Bits | Constant (`pkg/sdn/policy/zoneflows/mark.go`) | Meaning |
|------|-----------------------------------------------|---------|
| 0–11 | `MarkZoneMask` | VLAN ID of the zone the packet entered from; 0 is a packet no flow marked, the gateway's own among them |
| 16 | `MarkReply` | Reserved; no flow writes it |
| 17 | `MarkNoZone` | Reserved; no flow writes it |

No verdict reads the mark.

### Table 10 — activation gate

The gateway's base pipeline (`GatewayRuntime.EnsurePipeline`,
`pkg/sdn/gateway/pipeline.go`) installs the table 10 default (priority 0,
`goto_table:30`). The firewall service never edits that flow. Instead it
installs its own priority-2 catch-all `goto_table:20` in table 10 on
`Start` and removes it on `Stop`. The NAT service gates at
priority 1, the load balancer at priority 3 and the NAT64 service at
priority 4, so the gates are distinct OVS flows with independent lifecycles.
Identical match+priority would make the second `OFPFC_ADD` replace the
first: OpenFlow identifies a flow by (table, priority, match), and the
cookie scopes deletion rather than distinguishing flows on install, so two
services on one priority share a single resident gate and whichever owns its
cookie removes the other's gate on `Stop`. One priority per service, and
`TestGatewayGates_Table10PriorityIsUnique` holds them to it. With every
service stopped, table 10 contains exactly the flow the base pipeline
installed.

The NAT64 gate is why the service works on a gateway running neither the
firewall nor NAT: without it nothing enters table 20, and the divert below
would be installed but unreachable.

The firewall, NAT and load balancer never share a gateway with an enabled
overlay: under the overlay terminal table 10 is VXLAN decap authorisation,
whose miss drops unadmitted tunnelled frames, so a service gate there would
forward frames from revoked VTEPs. Validation refuses the combination with
`ErrOverlayServiceConflict`.

### Table 20 — conntrack gate

| Priority | Match | Actions |
|----------|-------|---------|
| 220 | `ip,nw_src=<internal CIDR>,nw_dst=EXT` | `ct(table=25,zone=Znat)` (hairpin divert, per static 1:1) |
| 210 | `in_port=<uplink>,ip,nw_dst=EXT` / `ip,nw_src=INT` | `ct(table=25,zone=Znat)` (static 1:1 divert, ingress / egress) |
| 200 | `in_port=<uplink>,ip,nw_proto=P,nw_dst=EXT,tp_dst=PORT` | `ct(table=25,zone=Znat)` (per DNAT rule) |
| 200 | `dl_vlan=<zone VLAN>,ipv6,nw_proto=58,icmp_type=133…137` | `goto_table:30` (ICMPv6 neighbor discovery, per zone) |
| 100 | `dl_vlan=<zone VLAN>,ip` | `ct(table=21,zone=Z)` (per zone) |
| 100 | `dl_vlan=<zone VLAN>,ipv6` | `ct(table=21,zone=Z)` (per zone) |
| 95 | `ip,nw_src=<internal CIDR>,nw_dst=<uplink destination prefix>` | `load:<selector>->NXM_NX_REG0[],ct(table=25,zone=Znat)` (uplink selection, multi-uplink NAT) |
| 90 | `ip,nw_src=<internal CIDR>` | `ct(table=25,zone=Znat)` — with `load:<default selector>->NXM_NX_REG0[]` in multi-uplink mode (SNAT divert) |
| 80 | `ipv6` | `goto_table:30` (NAT44 only: IPv6 passes untranslated, ND included) |
| 0 | (miss) | `goto_table:30` — the base pipeline's flow (`CookiePipeline`), not a service's |

**The table-20 miss belongs to the pipeline.** Every datapath service gates
table 10 into table 20 with an empty-match flow and then claims only the
frames it handles there, so what none of them claims (ARP, unclassified IPv4
and IPv6) needs one disposition that no single service owns. OVS's own table
miss is a drop, and two services that each installed a miss at one priority
would share a single flow that either one's cookie-scoped `Stop` deletes. The
pipeline installs it once; no service installs an empty-match table-20 flow.
`TestPipelineInvariant_EveryGatedTableHasAMiss` starts each datapath service
alone and asserts every table a gate or a `goto` routes into has an
empty-match miss; `TestPipelineInvariant_TheTableTwentyMissIsThePipelines`
asserts there is exactly one in table 20 and it carries the pipeline's
cookie.

### Table 21 — conntrack verdict

| Priority | Match | Actions |
|----------|-------|---------|
| 400 | `ct_state=+inv+trk,dl_vlan=V` | `drop` |
| 300 | `ct_state=+est+trk,dl_vlan=V` | `goto_table:30` |
| 300 | `ct_state=+rel+trk,dl_vlan=V` | `goto_table:30` |
| 200 | `ct_state=+new+trk,dl_vlan=V,ip,nw_dst=<subnet>` | `drop` (denied matrix pair) |
| 200 | `ct_state=+new+trk,dl_vlan=V,ipv6,ipv6_dst=<subnet6>` | `drop` (denied matrix pair, IPv6 twin) |
| 100 | `ct_state=+new+trk,dl_vlan=V,ip,nw_dst=<subnet>` | `ct(commit,zone=Z),goto_table:30` (allowed pair) |
| 100 | `ct_state=+new+trk,dl_vlan=V,ipv6,ipv6_dst=<subnet6>` | `ct(commit,zone=Z),goto_table:30` (allowed pair, IPv6 twin) |
| 0 | (miss) | `default-policy`: `goto_table:30` or `drop` |

Matrix verdicts are emitted for every `(from, to)` zone pair with a
VLAN-backed source and subnet-backed destination — including intra-zone
(`from == to`) pairs, because once traffic is gated through conntrack,
intra-zone connections also need a commit verdict.

**The compiler is dual-stack.** Every rule that matches an IP header is
emitted once per address family: the IPv4 rule and its IPv6 twin differ only in
the EtherType (`dl_type=0x0800` / `0x86dd`) and the destination field
(`nw_dst` / `ipv6_dst`). The tables here write `ip` and `ipv6` for the two
EtherTypes. A zone network without an IPv6 prefix still has its IPv6 traffic
gated into conntrack and subject to the default policy; it has no per-prefix
verdicts addressed to it. ICMPv6 neighbor discovery (RS/RA/NS/NA/redirect)
bypasses conntrack ahead of the gate because a segment cannot resolve its
gateway without it.
The `zoneflows` unit tests hold a static parity invariant: an IPv4 rule with
no IPv6 twin at the same table, priority and action fails the build.

### Table 25 — NAT

| Priority | Match | Actions |
|----------|-------|---------|
| 400 | `ct_state=+inv+trk` | `drop` |
| 300 | `ct_state=+est+trk` / `+rel+trk` | `goto_table:30` (translation auto-applied) |
| 260 | `ct_state=+new+trk,ip,nw_src=<internal CIDR>,nw_dst=EXT` | `ct(commit,zone=Znat,nat(dst=INT)),ct(commit,zone=Znat,nat(src=EXT)),goto_table:30` (hairpin: one entry carries both translations, so the inside server's reply is un-NATed on the way back) |
| 250 | `ct_state=+new+trk,in_port=<uplink>,ip,nw_dst=EXT` / `…,ip,nw_src=INT` | `ct(commit,zone=Znat,nat(dst=INT))` / `nat(src=EXT)` `,goto_table:30` (static 1:1, both directions; outranks pool SNAT so a 1:1 host never falls into the pool) |
| 200 | `ct_state=+new+trk,in_port=<uplink>,…` | `ct(commit,zone=Znat,nat(dst=IP:port)),goto_table:30` (per DNAT rule) |
| 100 | `ct_state=+new+trk,ip,nw_src=<internal>` | `ct(commit,zone=Znat,nat(src=EXT:pmin-pmax)),goto_table:30` (SNAT, single-address mode) |
| 100 | `ct_state=+new+trk,ip,nw_src=<internal>,reg0=<selector>` | `ct(commit,zone=Znat,nat(src=POOL:pmin-pmax)),goto_table:30` (SNAT per uplink pool; `POOL` is one address or an inclusive range `a-b`) |
| 0 | (miss) | `goto_table:30` |

**Multi-uplink NAT.** With more than one SNAT pool, the uplink an egress
connection leaves through is chosen at the table-20 divert and carried in
`reg0` (uplink index + 1; registers survive the `ct(table=25)` recirculation):
the default uplink's divert at priority 90 loads its selector, and every
destination prefix another uplink claims loads that uplink's selector at
priority 95. Table 25 then commits each selector to its own pool. Statics and
DNAT bindings are bound to the uplink whose pool or static set owns the
external address (the default uplink otherwise), so their `in_port` is that
uplink's port. The hairpin flows exist only when the NAT has an internal
prefix. This is the NAT service's own capability (`NATConfig.Uplinks` and
`NATConfig.Static` in `pkg/sdn/gateway/services/firewall`); the gateway does
not pass it the `uplinks` and `static` keys of the `nat` section, so a
gateway started from configuration runs the single-address flows only (see
[Configuration](./configuration.md#nat)).

IPv6 is passed untranslated at priority 80: the service is NAT44. OVS exposes
no per-pool exhaustion counter (`ct-stats` counts entries, not free ports), so
`NATHealth.Uplinks[].PoolExhaustion` is always false; exhaustion is observable
only as new connections failing to commit.

When both services are active, VLAN-tagged traffic of a firewall zone is
claimed by the firewall gates (priority 100) and is not source-NATed. SNAT
applies to traffic no zone gate claimed (untagged or routed). DNAT ingress
outranks the zone gates.

### Table 27 — NAT64 hand-off

Table 27 belongs to the `nat64:` service. OVS `ct(nat)`
cannot rewrite between address families, so translation is never an OpenFlow
action: the pipeline's whole job is to deliver frames addressed to the RFC
6052 translation prefix to the translator's port, where the Jool kernel
instance's netfilter hooks see them.

The flows are installed as one unit, and only as one unit — a
`goto_table:27` with nothing routing into 27 programs nothing while
reporting success:

| Table | Priority | Match | Action |
|---|---|---|---|
| 10 | 4 | (catch-all) | `goto_table:20` |
| 20 | 210 | `dl_type=0x86dd[,dl_vlan=V],ipv6_dst=<prefix>` | `goto_table:27` |
| 27 | 110 | `dl_type=0x86dd,vlan_vid=0x1000/0x1000,ipv6_dst=<prefix>` | `strip_vlan,mod_dl_dst:<translator MAC>,output:<translator port>` |
| 27 | 100 | `dl_type=0x86dd,ipv6_dst=<prefix>` | `mod_dl_dst:<translator MAC>,output:<translator port>` |
| 27 | 0 | (miss) | `goto_table:30` |

**The hand-off re-addresses the frame.** It arrives addressed to the zone's
router MAC. Output unchanged, the translator interface receives a frame for
another host (`PACKET_OTHERHOST`) and the kernel drops it in `ipv6_rcv`,
before the `PREROUTING` hook where Jool translates; a frame still carrying
its 802.1Q tag is not an IPv6 packet to the host at all. So the hand-off
rewrites the destination to the translator port's own MAC (read from OVSDB
`mac_in_use` at Start and on every reconcile) and strips the tag. The NAT64
VM suite (`make integration-test-nat64`) runs the datapath end to end against
the real module.

The divert at 210 outranks the firewall's per-zone gate (100) and NAT's
IPv6 pass (80), on the same reasoning as the DNAT divert: a frame addressed
to the translation prefix has no other disposition, because nothing routes
`64:ff9b::/96`. The alternative to translating it is dropping it for want of
a route, not adjudicating it against the zone matrix.

Zone policy is expressed at the gate instead. `client-zones:` names the
zones whose frames are diverted, matching each zone's VLAN; a zone that is
not named gets no translation. An empty list diverts every frame addressed
to the prefix.

The table-27 miss continues to table 30, so the table is never a black hole
for traffic that reaches it and matches nothing.

## Conntrack Zone Allocation

`pkg/sdn/ct.ZoneAllocator` hands out disjoint 16-bit conntrack zone IDs
(1–65535; zone 0 is the kernel default and reserved) to named owners:
`firewall/<zone-name>`, `nat/default`, `lb/<vip>`. Allocation is
deterministic — a truncated xxhash of `owner/key` picks the slot, linear
probing resolves collisions — so a
restart converges on the same layout unless colliding names are allocated in
another order.
The allocator is memory-only in `gatewayd`. The package also has a persister
that stores the snapshot as JSON in the bridge `external_ids` column
(`OVSExternalIDsPersister`, key `trusted-platform-ct-zones`), which no daemon
uses.

## Flow Ownership and Teardown

Every flow carries an owner cookie:

| Owner | Cookie | Mask |
|-------|--------|------|
| Firewall | `0xF1BE000100000000` | `0xFFFFFFFF00000000` |
| NAT | `0xF1BE000200000000` | `0xFFFFFFFF00000000` |
| Load balancer | `0xF1BE000300000000` | `0xFFFFFFFF00000000` |
| NAT64 | `0xF1BE000400000000` | `0xFFFFFFFF00000000` |
| Overlay | `0xF1BE000500000000` | `0xFFFFFFFF00000000` |
| Overlay neighbor discovery | `0xF1BE000600000000` | `0xFFFFFFFF00000000` |
| Base pipeline | `0xF1BE000000000000` | `0xFFFFFFFF00000000` |
| Perf flows (table 250, `platformctl sdn gateway perf flows`) | `0xF1BE00FF00000000` | full cookie |

The low 32 bits of a datapath service's cookie are a generation, fresh on
every start. Every service sweeps with the same mask, so the owner id in the high 32 bits
must be unique across services: two services sharing one delete each other's
flows on `Stop`, silently, while both keep reporting themselves healthy.
`TestServiceFlowCookies_OwnerIDsAreUnique` (`pkg/sdn/gateway`) holds the
registry to that.

- **Start** installs the new generation over whatever a process that exited
  without `Stop` left behind, then sweeps the owner's flows of every older
  generation. A `Start` that fails takes back its gate, its flows and its
  conntrack zones.
- **Stop** of the firewall removes the table 10 gate first (strict delete:
  exact table/priority/match/cookie), then sweeps everything else with one
  cookie-masked `OFPFC_DELETE`, then releases the conntrack zones. `Stop` of
  the NAT deletes the gate and its flows in the one cookie-masked delete.
- **Reconcile** (firewall) recompiles from the current zone set, batch-installs
  changed/missing rules (`OFPFC_ADD` replaces identical match+priority
  entries), then strict-deletes stale rules — the pipeline is never empty
  mid-update.

Strict deletion matters: a non-strict delete matches every flow at least
as specific as the given match regardless of priority, which could remove
neighboring rules. `DeleteFlowStrict` (`pkg/sdn/ovs`) pins table,
priority, match, and full-mask cookie.

## Component Map

| Component | Responsibility |
|-----------|----------------|
| `pkg/sdn/zone` | Zone schema, matrix compilation (`CompileMatrix`) |
| `pkg/sdn/policy/zoneflows` | `CompileStatefulMatrixRules` — matrix → ct flow strings |
| `pkg/sdn/ct` | Conntrack zone allocator |
| `pkg/sdn/ovs` | Match/action string grammar (`ct_state`, `pkt_mark`, `ct()`, `nat()`, `load`, `goto_table`), cookie/strict deletes |
| `pkg/sdn/openflow` | Wire encoders: `ActionCT`, `ActionNAT`, conntrack OXM fields |
| `pkg/sdn/gateway/services/firewall` | Service lifecycle: Start/Stop/Reconcile/Health, SNAT/DNAT management |
| `pkg/sdn/gateway` | `firewall`/`nat` service builders (`handlers.go`), health and reconcile accessors (`node.go`), runtime dependency injection (`runtime.go`) |

## Performance

What determines firewall throughput.

The firewall is a set of OVS conntrack flows (`ct()` / `ct_state`). Packets
are filtered entirely in the kernel OVS datapath; there is no Go userspace
packet path.

### Performance Characteristics

Firewall performance is determined by the kernel OVS datapath (megaflow
cache hit rate, conntrack table sizing) and by NIC hardware offload support,
not by Go code. Established connections match the `+est` flow in table 21,
which skips the zone matrix, and are eligible for conntrack offload on NICs
that support it (see [hw-offload.md](../performance/hw-offload.md)).

No throughput figures are published. To measure a gateway, follow
[Validating hardware offload](../engineering.md#validating-hardware-offload).

### Tuning Guidelines

The platform sets none of these; they are standard OVS practice:

- Keep the zone count modest: the verdict table holds up to one rule per
  zone pair and address family.
- Size the kernel conntrack table (`net.netfilter.nf_conntrack_max`)
  and timeouts for the expected connection churn.
- Enable NIC offloads (checksum, TSO, and tc flower/OVS hardware
  offload where supported) for the datapath NICs.

### Monitoring

Datapath counters are exposed by OVS itself:

```bash
ovs-appctl dpctl/show -s          # datapath packet/byte/flow stats
ovs-appctl dpctl/ct-stats-show    # conntrack entry counts by state
ovs-ofctl -O OpenFlow13 dump-flows br-int   # per-flow packet/byte counters
```

## See Also

- [README](./README.md) — overview and enablement
- [Configuration](./configuration.md) — config reference
- [Performance](#performance) — datapath performance and tuning
