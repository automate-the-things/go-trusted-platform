# BGP reference standards

> **Status: REFERENCE** · Last verified: 2026-12-27
> Index of the BGP standards copied verbatim into this folder.

The standards in this directory are copied verbatim and never edited; a new revision replaces its file.

| File | Title | Status | Implemented in |
|---|---|---|---|
| [rfc4724.txt](rfc4724.txt) | Graceful Restart Mechanism for BGP | RFC | `pkg/sdn/bgp/`: the speaker advertises the capability by default, with a restart time of 120 seconds (`gateway.bgp.graceful-restart`, `gateway.bgp.graceful-restart-time`). Keeping the kernel routes while the speaker restarts is not implemented; see [docs/gateway/supervisor.md](../../gateway/supervisor.md#e-bgp-graceful-restart-per-rfc-4724) |
