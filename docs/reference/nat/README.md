# NAT reference standards

> **Status: REFERENCE** · Last verified: 2026-12-29
> Index of the standards on network address translation copied verbatim into this folder.

The standards in this directory are copied verbatim and never edited; a new revision replaces its file. All five are Best Current Practice.

| File | Title | Revision | Updated by | Verified technical errata | Implemented in |
|---|---|---|---|---|---|
| [rfc4787.txt](rfc4787.txt) | Network Address Translation (NAT) Behavioral Requirements for Unicast UDP | RFC 4787, January 2007 | RFC 6888, RFC 7857 | none | planned: a tenant's way out of its VRF ([plan 301](../../plans/301.md), slice `exit-datapath`) |
| [rfc5382.txt](rfc5382.txt) | NAT Behavioral Requirements for TCP | RFC 5382, October 2008 | RFC 7857 | none | planned: a tenant's way out of its VRF ([plan 301](../../plans/301.md), slice `exit-datapath`) |
| [rfc5508.txt](rfc5508.txt) | NAT Behavioral Requirements for ICMP | RFC 5508, April 2009 | RFC 7857 | none | `pkg/sdn/gateway/services/loadbalancer/icmp.go` (ICMP errors about a VIP's connections, IPv4); planned: a tenant's way out of its VRF ([plan 301](../../plans/301.md), slice `exit-datapath`) |
| [rfc6888.txt](rfc6888.txt) | Common Requirements for Carrier-Grade NATs (CGNs) | RFC 6888, April 2013 | none | none | planned: a tenant's way out of its VRF ([plan 301](../../plans/301.md), slice `exit-datapath`) |
| [rfc7857.txt](rfc7857.txt) | Updates to Network Address Translation (NAT) Behavioral Requirements | RFC 7857, April 2016 | none | 9306 (section 3): port overlapping conflicts with endpoint-independent mapping | planned: a tenant's way out of its VRF ([plan 301](../../plans/301.md), slice `exit-datapath`) |
