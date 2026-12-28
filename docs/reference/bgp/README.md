# BGP reference standards

> **Status: REFERENCE** · Last verified: 2026-12-28
> Index of the BGP standards copied verbatim into this folder.

The standards in this directory are copied verbatim and never edited; a new revision replaces its file.

| File | Title | Status | Implemented in |
|---|---|---|---|
| [rfc4724.txt](rfc4724.txt) | Graceful Restart Mechanism for BGP | RFC; updated by RFC 8538; erratum 7915 | `pkg/sdn/bgp/`: the speaker advertises the capability by default, with a restart time of 120 seconds (`gateway.bgp.graceful-restart`, `gateway.bgp.graceful-restart-time`). Keeping the kernel routes while the speaker restarts is not implemented; see [docs/gateway/supervisor.md](../../gateway/supervisor.md#e-bgp-graceful-restart-per-rfc-4724) |
| [rfc8538.txt](rfc8538.txt) | Notification Message Support for BGP Graceful Restart | RFC; updates RFC 4724 | `pkg/sdn/bgp/speaker.go`: the speaker sets the N bit for the instance and for each peer. The NOTIFICATION messages, the Hard Reset among them, are GoBGP's; no test reads them at the peer yet |
