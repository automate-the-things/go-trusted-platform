# Gateway bring-up: standing the first gateway beside the routers

> **Status: NORMATIVE** · Scope: `gatewayd` on a gateway-role node with WAN uplinks ·
> Last verified: 2026-12-23
>
> Companion documents: [`docs/gateway/user.md`](../gateway/user.md) (what each
> section configures), [`docs/gateway/architecture.md`](../gateway/architecture.md)
> (why the shape is what it is), [`docs/installer/`](../installer/) (how the
> binary and its OpenRC service get onto the node).

This is the procedure that brings a gateway up **beside** the routers it will
eventually replace, with **zero blast radius**: its tunnels and BGP sessions
come up against the live relay, it announces nothing, and the existing routers
stay the only origin of the address space throughout. Nothing here changes what
the internet sees. The cutover — the gateway taking the first-hop addresses and
the sessions — is a separate procedure and is not described here.

Read it end to end before starting. Every step says what it proves and how to
undo it.

---

## 1. What this proves, and what it deliberately does not

The gateway datapath has three independent halves, and this procedure exercises
them in the only order where a failure is cheap:

| Step | Proves | Blast radius if it fails |
|---|---|---|
| Tunnels up | The transport reaches the relay over both ISPs | none — the relay ignores an extra tunnel |
| Sessions up, announcing nothing | The speaker, its authentication, timers, filters and BFD | none — an iBGP client that exports no path changes no routing table |
| A test prefix originated and withdrawn | The origination path end to end, and that withdrawal is clean | one prefix nobody routes to |

What it does **not** prove, and must not be assumed from a green run:

- **That the ladder is the one the routers apply.** The template carries the
  local-pref values (step 4). What a bring-up cannot show is the ladder
  bearing load: until the cutover the routers' own sessions still carry the
  traffic, so a wrong value here changes nothing and proves nothing.
- **Return-path symmetry.** The template declares one `routing-uplinks:` table
  per ISP and pins each tunnel to its own with `uplink:`, so no static
  relay host routes are needed. What a bring-up cannot show is that the ISP's
  next hop in the template (`gateway-v4`) is the real one; check it against the
  circuit.
- **Encrypted transport.** `transport: ipsec` is selectable per tunnel (keys by
  `ipsec.key-ref`, see [`docs/gateway/user.md`](../gateway/user.md)). The
  template runs plain GRE.

None of the three is a reason to delay bring-up.

---

## 2. Preconditions

1. **The node runs gatewayd.** Alpine with OpenRC; `/etc/init.d/gatewayd` and
   the binary come from the installer ([`docs/installer/`](../installer/)), not
   by hand. `rc-service gatewayd status` reports it stopped or running, not
   missing.
2. **platformd is healthy on the same node** and owns the OVS bridge. gatewayd
   attaches to it; it does not create it.
3. **The control-plane identity exists** — `/etc/gatewayd/{client.pem,
   client-key.pem,cp-ca.pem}`, and the client certificate's common name equals
   the config's `gateway-id`. The template sets `control-plane.enabled: true`,
   so gatewayd refuses to start without them. To bring the datapath up before
   the identity exists, set `control-plane.enabled: false`: the telemetry and
   desired-config loops do not run and the gateway is invisible to the control
   plane.
4. **The key store holds the session secrets** under the references the config
   names (`kms://…`). A reference that does not resolve fails the start with a
   typed error and programs nothing — that is the intended behaviour, not a bug
   to work around by inlining a key.
5. **The relay operator is ready.** The relay side needs the changes in
   section 7 before any session can establish. Coordinate: the gateway retrying
   a refused session is harmless, but you will be debugging the wrong end.
6. **You know the addressing.** In this runbook's example addressing
   (environment 4 of the [reference network](../architecture/reference-network.md))
   the gateway (`edge-01`) holds node address `10.4.6.2` on the control-plane
   zone (VLAN 406), takes its tunnel `/31`s from the tunnel point-to-point range
   `10.4.128.0/22`, and uses `203.0.113.4` as its public identity until the
   cutover; any existing routers' addresses stay untouched. The template is
   written with environment 18's addresses, in `198.18.0.0/16`.

---

## 3. Step 1 — tunnels to the relay over both uplinks

Copy
[`configs/platform/templates/dedicated/supermicro/x10/gatewayd.yaml`](../../configs/platform/templates/dedicated/supermicro/x10/gatewayd.yaml)
to `/etc/gatewayd/config.yaml` and replace the addresses with this
deployment's. The `tunnels:` list is one entry per (relay × uplink), so a
single ISP failing leaves a tunnel standing; with a second relay, add its two
entries the same way:

```yaml
  tunnels:
    - name: gre-relay-ispa
      type: gre
      uplink: isp-a                # the routing-uplinks entry it is pinned to
      local: 198.51.100.6          # this gateway's address on the ISP A link
      remote: 203.0.113.100        # the relay
      tunnel-ip: 10.4.128.2/31     # from the tunnel point-to-point range
      tunnel-ipv6: "2001:db8:0:1::/127"
    # … one per (relay × uplink)
```

Take each tunnel's `/31` from the environment's tunnel point-to-point range
(`10.4.128.0/22`), never its first `/31` (`10.4.128.0/31` is the reserved
gateway HA sync link). If existing routers run tunnels of their own, keep
their addresses out of that range: reusing one silently steals a live
session.

The shipped template carries the `transit:` and `bgp:` sections, so the
sessions in step 2 come up from the same file. The transit service, and with it
the BGP speaker, starts whenever a `bgp:` section exists; `transit.enabled:
false` does not stop it. To bring up the tunnels alone, leave the `bgp:`
section out and set `transit.enabled: false`.

Start the daemon and confirm the interfaces exist and carry their
addresses:

```sh
rc-service gatewayd start
ip -brief link show type gre
ip -brief addr show gre-relay-ispa       # expect BOTH the /31 and the /127
```

> **Return-path note.** Each tunnel's `uplink:` pins its outer packets to the
> routing table of the ISP they are sourced from, so the kernel does not
> hash them across both ISPs. Confirm it with `ip rule show` (a rule per
> uplink address and per tunnel) and `ip route show table 101`; if the
> template's `routing-uplinks:` are removed, add a host route per relay by hand:
> `ip route add 203.0.113.100/32 via <ispa-gateway> dev <ispa-if>`, and record
> it, because the [rollback](#10-rollback) removes it.

**Undo:** `rc-service gatewayd stop` removes every tunnel the daemon created.

---

## 4. Step 2 — iBGP sessions that announce nothing

The `bgp:` block establishes one session per tunnel. Three properties make this
step safe, and all three are visible in the template:

- **`announce:` is empty.** It is the export allow-list; with RFC 8212
  default-deny in force, an empty list means the session exports no path at
  all. The routers remain the only origin.
- **`max-prefixes` is small** (10). The relay sends a default route and nothing
  else; a relay that suddenly offers a full table tears the session down instead
  of filling the gateway's RIB.
- **`import-allow` is explicit** — default route only, v4 and v6.

Authentication: the template's sessions use TCP-MD5. The template also carries a
TCP-AO keychain, but GoBGP 4.9 has no field binding a keychain to a session, so
a peer asking for `tcp-ao` is refused at start rather than run unauthenticated.
**A FIPS build refuses `md5`** — bring-up therefore runs a non-FIPS build;
record that decision for this deployment.

Restart and watch the sessions come up:

```sh
rc-service gatewayd restart
tail -f /var/log/trusted-platform/gatewayd.log
```

Confirm from the relay side; the platform's own BGP verbs do not reach the
speaker (see [Known gaps](#11-known-gaps-at-bring-up)):

```sh
# on the relay
birdc show protocols all | grep -A5 <the new client>
```

Expect `Established`, and BFD up if the relay has it enabled. Expect **zero**
routes received from the gateway. A session that establishes and exports
something is a misconfiguration: stop and re-read `announce:`.

**Undo:** `rc-service gatewayd stop`. It closes the sessions; nothing the relay
learned changes, because it learned nothing.

---

## 5. Step 3 — originate one test prefix, then withdraw it

Use a prefix **the routers do not announce** and nobody routes to. Add it to
the export allow-list and restart:

```yaml
    announce:
      ipv4: ["203.0.113.128/25"]     # a test slice of your space that nothing routes to
      ipv6: []
```

```sh
rc-service gatewayd restart
```

Verify at the relay; with more than one, at **every** relay:

```sh
birdc show route where net ~ [ 203.0.113.128/25 ]
birdc show route all 203.0.113.128/25        # the session is iBGP: the AS path is empty
```

Then remove it and restart again, and confirm it is gone from every relay
within the hold time. A prefix that lingers after withdrawal is the finding
this step exists to catch — investigate before going further, because the
cutover depends on clean withdrawal.

> The verbs `platformctl sdn gateway bgp announce --prefix` and `withdraw
> --prefix` exist, but platformd has no link to gatewayd's speaker and answers
> "not configured". The config plus a restart is the way to announce.

**Undo:** remove the prefix from `announce:`, restart, verify absence.

---

## 6. Step 4 — traffic-engineering parity

When the gateway is to replace routers that rank their sessions, it must rank
its own the same way: a local-pref ladder applied **inbound** on each session,
and any MED the routers send outbound. The template carries a two-session
ladder:

| Session | Tunnel | local-pref (import) |
|---|---|---|
| ISP A to the relay | `gre-relay-ispa` | 200 |
| ISP B to the relay | `gre-relay-ispb` | 100 |

**An AS-path prepend that steers inbound traffic is not the gateway's.** It
belongs to the relay's own eBGP policy toward its upstream. Adding one to the
gateway's export would lengthen the path every relay re-announces and shift
inbound traffic.

**Verify.** The ladder ranks the paths the gateway *imports*, so it is never
visible at the relay; check it in the gateway's log, where each `adding BGP
peer` line carries `import_attributes` with the value. What the relay
does show, with step 3's test prefix originated, is the path the gateway
exports: any MED on it must be the one the routers send, and it must carry no
AS-path prepend.

```sh
birdc show protocols all <gateway-session>
birdc show route all where proto = "<gateway-session>"
```

Withdraw the test prefix again when done.

**If a value disagrees with the routers, fix the template and restart
gatewayd.** Do not adjust the relay to match: preference configured at the
relay is not preference the gateway owns, and it would silently change
behaviour when the routers' own policy leaves with them at cutover. Read any
MED the routers set off the routers themselves; the template sets none.

---

## 7. Relay-side changes (the other operator's work)

These are changes on the relay hosts, not on the platform. They are listed here
so both ends are planned together; the authority for the current relay topology
is the relay operator's own documentation, not this file, and **no credential
or device configuration from that side belongs in this repository**.

1. **Accept the gateway as an additional iBGP client** — one neighbour per
   tunnel, same AS, `next hop self`, import filtered to the site's own prefixes,
   export limited to the default route, matching MD5 secret.
2. **The tunnel interfaces** at the relay end of each new tunnel, with the
   matching addresses from step 1, brought up at boot like the existing ones.
3. **Firewall**: proto 47 from the gateway's two WAN addresses, and the session
   traffic inside each new tunnel interface.
4. **BFD**, if the relay runs it for the existing clients — same intervals as
   the template.
5. **Confirm the ROAs** for the announced space are valid for the origin AS
   before the cutover; upstreams that drop RPKI-invalid announcements will drop
   the gateway's the moment it originates.

---

## 8. The host packet filter

`hostfw:` is what stands between the WAN and the daemon's own sockets, and its
allowances are deliberately narrow:

- **GRE (proto 47) only from the relay addresses**, only on the WAN links.
- **BGP (179) and BFD (3784) only on the tunnel interfaces** — never on the WAN
  links themselves, so a scan of the public address finds nothing.
- ICMP and ICMPv6 rate-limited, with neighbour discovery always allowed.

Verify after the sessions are up:

```sh
nft list table inet tp_host
nmap -Pn -p 179,3784 <the gateway's public address>     # both filtered
nmap -Pn -p 179 <the gateway's tunnel address>          # open from the relay only
```

A listener that answers on the WAN address is a finding: the inventory the
service renders from is the set of listeners the daemon declared, so an
unexpected open port means something is listening that nobody declared.

---

## 9. Verification checklist

Run all of it, in order, before calling bring-up done:

- [ ] All tunnel interfaces exist and hold their addresses (`ip -brief addr`).
- [ ] Every session **Established** at the relay, and holding for at least one
      full hold-timer cycle without a flap.
- [ ] BFD up on every session that has it enabled.
- [ ] **Zero** prefixes received from the gateway at any relay.
- [ ] The existing routers' sessions are unchanged — same count, same uptime,
      no flap in their logs during the whole procedure. *This is the one that
      matters: bring-up is a success only if nothing else moved.*
- [ ] The test prefix appeared at every relay and disappeared cleanly.
- [ ] While it was up, the relay recorded **no** AS-path prepend from the
      gateway, and no MED the routers do not send.
- [ ] `nft list table inet tp_host` shows the intended allowances and a `drop`
      policy; the port scan above is filtered on the WAN address.
- [ ] The control plane shows the gateway reporting (`/api/v1/gateway/state`),
      and its snapshot's service statuses match what is actually running.
- [ ] The node's own management access still works from a second session that
      you opened **before** starting.

---

## 10. Rollback

In reverse order, and each step is independent:

1. Remove the test prefix from `announce:` and restart.
2. `rc-service gatewayd stop` — every tunnel, session and flow the daemon
   created goes with it. The base pipeline is removed. On a bridge provisioned
   `secure` (the prescribed mode) the fail-mode is left as it is and platformd's
   own flows keep working; on a bridge provisioned `standalone` the fail-mode is
   restored, and Open vSwitch flushes every flow on the bridge when it changes,
   platformd's included.
3. Remove the static relay host routes added in step 1's note.
4. `rc-update del gatewayd default` if the node should not start it again.

platformd is untouched throughout: it owns the bridge, gatewayd only adds to it
and cleans up after itself on stop.

---

## 11. Known gaps at bring-up

| Gap | Effect on bring-up |
|---|---|
| Nothing drives `Rekey` on a timer for `ipsec` tunnels | Keys rotate by service restart |
| `platformctl sdn gateway bgp status`, `peers`, `routes`, `announce` and `withdraw` reach no speaker: every transport answers "not configured" ([`docs/gateway/api.md`](../gateway/api.md) §3) | Sessions are checked at the relay; announce and withdraw are config plus restart |
| GoBGP 4.9 cannot bind a TCP-AO keychain to a session | TCP-MD5 and a non-FIPS build for bring-up |
| Transit starts whenever `bgp:` exists | `transit.enabled: false` does not gate it; the section must be absent to keep the speaker out of a start |
