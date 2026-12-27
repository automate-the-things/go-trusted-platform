# Intel TDX: API

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

There is no TDX field or method on gRPC, REST, QUIC or MCP yet. The only
contract is the input and data of the `vm` policy:
[architecture.md](architecture.md#the-confidential-vm-decision).
