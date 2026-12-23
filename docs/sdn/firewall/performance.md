# Firewall Performance

> **Status: REFERENCE** · Last verified: 2026-12-23
> What determines firewall throughput.

The firewall is a set of OVS conntrack flows (`ct()` / `ct_state`). Packets
are filtered entirely in the kernel OVS datapath; there is no Go userspace
packet path.

## Performance Characteristics

Firewall performance is determined by the kernel OVS datapath (megaflow
cache hit rate, conntrack table sizing) and by NIC hardware offload support,
not by Go code. Established connections match the `+est` flow in table 21,
which skips the zone matrix, and are eligible for conntrack offload on NICs
that support it (see [hw-offload.md](../performance/hw-offload.md)).

No throughput figures are published. To measure a gateway, follow
[performance/x10-lab-validation.md](../performance/x10-lab-validation.md).

## Tuning Guidelines

The platform sets none of these; they are standard OVS practice:

- Keep the zone count modest: the verdict table holds up to one rule per
  zone pair and address family.
- Size the kernel conntrack table (`net.netfilter.nf_conntrack_max`)
  and timeouts for the expected connection churn.
- Enable NIC offloads (checksum, TSO, and tc flower/OVS hardware
  offload where supported) for the datapath NICs.

## Monitoring

Datapath counters are exposed by OVS itself:

```bash
ovs-appctl dpctl/show -s          # datapath packet/byte/flow stats
ovs-appctl dpctl/ct-stats-show    # conntrack entry counts by state
ovs-ofctl -O OpenFlow13 dump-flows br-int   # per-flow packet/byte counters
```

## See Also

- [Architecture](./architecture.md) - Internal design
- [Configuration](./configuration.md) - Config reference
- [README](./README.md) - Overview
