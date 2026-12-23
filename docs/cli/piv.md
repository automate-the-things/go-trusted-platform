# `platformctl piv`

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `platformctl piv` command reference, wire mapping and scopes.

PIV (Personal Identity Verification, NIST SP 800-73-4) smartcard operations.

Routes through `platform.Client.PIV()` and the platform SDK PIV service
adapter. The device implementation remains in the composed security stack.
The platform's only PIV code is the backend adapter
`pkg/app/backends/piv.go` (`PIVBackend`), which delegates every call to the
go-xkms PIV manager through the SDK re-export; it never imports
`go-xkms/pkg/piv` directly, and nothing in the daemon constructs it (see below).

**platformd does not wire a PIV backend**, so every subcommand, `import`
included, answers `piv: backend not configured` (`ErrPIVNotConfigured`). The
backend needs a go-xkms PIV manager initialized with a slot certificate store,
and `WireSDKBackends` (`pkg/app/backends/sdk_wiring.go`) constructs none.

The subcommands honor the [global flags](../daemon/cli.md) `--config`,
`--context`, `--transport`, `--server`, `--output`.

## Slot reference (NIST SP 800-73-4)

| Slot | Purpose |
|------|---------|
| `9a` | PIV Authentication |
| `9c` | Digital Signature |
| `9d` | Key Management |
| `9e` | Card Authentication |
| `F9` | Attestation (vendor-specific) |
| `82`-`95` | Retired Key Management |

## Subcommands

### `piv list-devices`

Enumerate attached PIV devices. No flags of its own.

```
platformctl piv list-devices
```

### `piv list-slots`

List the slots on a specific device.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--device` | string | _(required)_ | Device ID from `list-devices` |

```
platformctl piv list-slots --device <device-id>
```

### `piv info`

Inspect one slot. Returns the public key (PEM) and certificate (PEM) when
present.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--device` | string | _(empty)_ | Device ID from `list-devices` |

```
platformctl piv info --slot 9a
platformctl piv info --slot 82 --device <device-id>
```

### `piv generate`

Generate a fresh key in a slot. Private key never leaves the device.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--algorithm` | string | _(required)_ | `rsa`, `ecdsa` or `ed25519` |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv generate --slot 9c --algorithm ecdsa --pin <pin>
```

| `--algorithm` | Notes |
|---------------|-------|
| `rsa` | RSA; the key size depends on the device |
| `ecdsa` | ECDSA P-256 / P-384 depending on device |
| `ed25519` | Ed25519 (not all devices) |

### `piv import`

**Unsupported.** `PIVBackend.Import` returns `ErrPIVKeyImportUnsupported` and
writes nothing, because the SDK re-exports no PIV private-key import. While no
backend is wired, platformd answers `piv: backend not configured` before it
gets there. Use `generate` instead.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--key-file` | string | _(required)_ | Path of the private key (PEM) |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv import --slot 82 --key-file ./key.pem --pin <pin>   # error
```

`ErrPIVKeyImportUnsupported` maps to REST `501 Not Implemented` (Unix too), gRPC
`Unimplemented`, QUIC `StatusNotImplemented` and an MCP tool error.

### `piv sign`

Sign a payload with the key in the specified slot.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |
| `--input-file` | string | _(required)_ | File to sign |
| `--pin` | string | _(required)_ | User PIN |

```
platformctl piv sign --slot 9c --input-file ./data.bin --pin <pin>
```

### `piv attest`

Produce an attestation certificate for the slot's key.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--slot` | string | _(required)_ | Slot ID |

```
platformctl piv attest --slot 9a
```

### `piv reset`

Factory-reset a device. Destructive: all keys, certs, and slot
configuration are lost. Requires `--yes-i-understand` to confirm.

| Flag | Type | Default | Meaning |
|------|------|---------|---------|
| `--device` | string | _(required)_ | Device ID from `list-devices` |
| `--yes-i-understand` | bool | `false` | Must be set, or the command refuses |

```
platformctl piv reset --device <device-id> --yes-i-understand
```

## Exit codes

Non-zero on any SDK error. Typed errors live in
`sdk/go/services/piv/errors.go`.

## Wire surface

Every CLI subcommand maps 1:1 to a REST endpoint, gRPC RPC, QUIC opcode,
and MCP tool. The CLI opens the selected platform SDK transport and dispatches
through the PIV service client exposed by `platform.Client.PIV()`.

| Subcommand | REST | MCP tool |
|------------|------|----------|
| `piv list-devices` | `GET /api/v1/piv/devices` | `platform_piv_list_devices` |
| `piv list-slots` | `GET /api/v1/piv/devices/{device}/slots` | `platform_piv_list_slots` |
| `piv info` | `GET /api/v1/piv/slots/{slot}` | `platform_piv_slot_info` |
| `piv generate` | `POST /api/v1/piv/slots/{slot}/generate` | `platform_piv_generate` |
| `piv import` | `POST /api/v1/piv/slots/{slot}/import` | `platform_piv_import` |
| `piv sign` | `POST /api/v1/piv/slots/{slot}/sign` | `platform_piv_sign` |
| `piv attest` | `POST /api/v1/piv/slots/{slot}/attest` | `platform_piv_attest` |
| `piv reset` | `POST /api/v1/piv/devices/{device}/reset` | `platform_piv_reset` |

MCP `platform_piv_sign` takes a base64-encoded payload and returns the
signature base64-encoded.

### Transports and scopes

Every subcommand is served by the daemon over REST, gRPC, QUIC, MCP and the Unix
socket, and the SDK client for each transport is tested against the daemon's real
handlers. QUIC uses category opcode `0x9B` with the sub-opcode in `payload[0]`.
The embedded transport dispatches every RPC in-process through
`ServiceRegistry.PIV`.

The scope a subcommand needs is not the same on every transport: gRPC
(`pkg/api/grpc/method_permissions.go`), QUIC
(`pkg/api/quic/opcode_permissions.go`) and MCP (`pkg/api/mcp/tool_permissions.go`)
each keep their own table, and they differ for `sign` and `reset`. REST checks
the scope of the matching gRPC method.

| Subcommand | gRPC method (`platform.v1.PIVService`) | QUIC sub-opcode | gRPC / REST scope | QUIC scope | MCP scope |
|------------|----------------------------------------|-----------------|------------|------------|-----------|
| `piv list-devices` | `ListDevices` | `0x01` | `piv:read` | `piv:read` | `piv:read` |
| `piv list-slots` | `ListSlots` | `0x02` | `piv:read` | `piv:read` | `piv:read` |
| `piv info` | `SlotInfo` | `0x03` | `piv:read` | `piv:read` | `piv:read` |
| `piv generate` | `Generate` | `0x04` | `piv:write` | `piv:write` | `piv:write` |
| `piv import` | `Import` | `0x05` | `piv:write` | `piv:write` | `piv:write` |
| `piv sign` | `Sign` | `0x06` | `piv:use` | `piv:write` | `piv:write` |
| `piv attest` | `Attest` | `0x07` | `piv:read` | `piv:read` | `piv:read` |
| `piv reset` | `Reset` | `0x08` | `piv:delete` | `piv:delete` | `piv:write` |

gRPC (TCP), REST, QUIC and MCP refuse a token that lacks the scope (`PermissionDenied`
/ REST 403 / `StatusPermissionDenied`). QUIC refuses a caller with no principal the same
way; under mTLS the client certificate is the principal and holds every scope
([`docs/daemon/api.md`](../daemon/api.md) §5). The Unix socket is local and not
token-gated. Scopes are minted by the broker from the subject's IAM
permissions, so a role gains a PIV scope by being granted that permission. A
role that runs every subcommand on every transport needs `piv:read`,
`piv:write`, `piv:use` and `piv:delete`.
