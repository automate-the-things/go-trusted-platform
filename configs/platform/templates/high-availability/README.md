# High-Availability Deployment Profile

Full HA cluster layout:

- 3 control-plane nodes (Raft quorum)
- 2 gateway nodes (a shared virtual address per zone)
- 2 compute nodes (workload redundancy)

## Templates

The three control-plane templates are under `supermicro/x10/cp1..cp3`
(`cp1/control-plane.yaml`, `cp2/control-plane.yaml`, `cp3/control-plane.yaml`):
the x10 dedicated control plane with node-id 1, 2 and 3, one shared
`deployment-id`, all three members in `join-addresses`, `pebble` storage and
Raft mutual TLS. Each member names one datastore, the clustered one: there
is no `dns.quicbaas` block, because platformd hands DNS the clustered
QuicBaaS datastore, so DNS zones replicate with the rest of the control
plane's state. The compute pair is under `supermicro/x10/compute1` and
`supermicro/x10/compute2` (`compute1/compute.yaml`, `compute2/compute.yaml`):
the x10 dedicated compute node twice, differing only in node identity
(hostname, host and BMC addresses, TPM serial). QuicBaaS on a compute node
runs standalone with the `file` backend; it is not a Raft member.
There is no gateway template in this profile.

## Intended Use

- Production deployments with availability SLOs
- Multi-tenant platforms where datastore and gateway resilience matter

The network follows the HA topology of the reference network
(`docs/architecture/reference-network.md`): the same zones and port classes
as `dedicated/`, on a vPC/MLAG switch pair, with the gateway pair sharing each
zone's `.1` as a VRRP address (`.2` and `.3` are the gateway nodes). You
configure that address yourself, in the
[`fhrp:` section](../../../../docs/gateway/engineering.md#first-hop-redundancy-fhrp)
of each gateway's configuration. The plan reserves `10.E.128.0/31`
(`198.18.128.0/31` on the address base of these templates) for a link between the two gateways; replicating
NAT and connection-tracking state over it is not implemented.

QuicBaaS runs full Raft consensus across the 3 control-plane nodes. Raft is
engaged by `join-addresses`, not by the storage backend (there is no `raft`
backend; these nodes use `pebble`): each control-plane node lists
all three members as `id=host:port`, names its own entry in `raft-address`,
shares one `deployment-id`, and sets the three `raft-tls-*-file` keys, because
Raft between peers is always mutual TLS. The templates name `tls.crt`, `tls.key`
and `ca.crt` under `/etc/trusted-platform/raft/`; you supply these files on each
member.
[configs/platform/cluster/](../../cluster/) holds a working three-server
example, and [docs/cluster/user.md](../../../../docs/cluster/user.md) the rules.

See [dedicated/](../dedicated/) for the three-node profile with one node per role.
