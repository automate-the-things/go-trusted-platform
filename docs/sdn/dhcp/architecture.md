# DHCP Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> The DHCP server's components, message handling and Go interface.

## Overview

`pkg/sdn/dhcp` is a DHCPv4 server built on the CoreDHCP `server4` library. It
takes every address from an `ipam.Allocator`. gatewayd runs it for its `dhcp:`
section (see [Configuration](configuration.md)), with an allocator that asks
platformd for each address.

## Components

```
                     CoreDHCPServer
┌──────────────────────────────────────────────────────┐
│   eth0                 eth1                 br0      │
│ server4 socket      server4 socket      server4 ...  │
│      │                   │                   │       │
│  IPAMPlugin          IPAMPlugin          IPAMPlugin  │
│  (pool "mgmt")       (pool "tenant")     (...)       │
│      │                   │                   │       │
│  PXEPlugin (only on an interface with PXE options)   │
│                                                      │
│  shared: LeaseStore, statsCollector                  │
└──────────────────────────┬───────────────────────────┘
                           │
                     ipam.Allocator
```

| Component | File | Role |
|-----------|------|------|
| `CoreDHCPServer` | `coredhcp.go` | Starts and stops one socket per interface, sends the replies, counts them |
| `IPAMPlugin` | `plugin_ipam.go` | Answers DHCP messages and allocates from one IPAM pool |
| `PXEPlugin` | `plugin_pxe.go` | Adds network-boot options to an offer or acknowledgement |
| `LeaseStore` | `lease_manager.go` | Leases in memory, by IP and by MAC |
| `statsCollector` | `server.go` | Atomic counters behind `Stats()` |

Every interface has its own pool, options and plugins. The lease store and the
counters are shared.

## Server lifecycle

`NewCoreDHCPServer(config, allocator, opts...)` validates the configuration
and refuses a nil allocator (`ErrNilIPAMAllocator`).
`WithCoreDHCPLogger` and `WithCoreDHCPLeaseStore` are its options.

`Start` does this for each interface:

1. Fill in the default lease, T1 and T2 times.
2. Create the `IPAMPlugin`, and the `PXEPlugin` when the interface has `PXE`
   options.
3. Open a UDP socket on `0.0.0.0:67`, scoped to the interface with
   `SO_BINDTODEVICE`. A socket bound to a unicast address would not receive
   the broadcast of a client that has no address yet.
4. Serve in a goroutine.

If one interface fails, those already started are stopped and `Start` returns
an `ErrInterfaceOperation`. `Stop` closes the sockets and the plugins. Closing
a plugin also closes the shared lease store.

## Message handling

```
UDP packet on the interface
   │
   ▼
createHandlerFunc: count the packet, build a reply skeleton
   │
   ▼
IPAMPlugin.Handler4(): dispatch by message type
   │
   ├─ no reply (nil) ──► nothing is sent
   ▼
PXEPlugin.Handler4(): only for an OFFER or ACK, only with PXE options
   │
   ▼
set the server identifier (option 54) to the interface's Address
   │
   ▼
send, count, update the active lease count
```

Every reply the IPAM plugin builds is sent: OFFER, ACK and NAK.
A RELEASE, a DECLINE and a failed allocation on DISCOVER get none.

`replyDestination` picks where the reply goes. A request that came from an
address is answered there. A request from `0.0.0.0` is answered at the relay
(`giaddr`, port 67) if it names one, else at the client's address (`ciaddr`,
port 68), else by broadcast on port 68.

## IPAM plugin

| Message | What the plugin does | Reply |
|---------|----------------------|-------|
| DISCOVER | Renews the client's active lease, or allocates an address and records a lease | OFFER; none if the allocation fails |
| REQUEST | Renews the client's lease for the requested address, or allocates that specific address | ACK, or NAK |
| RELEASE | Checks that the lease belongs to the MAC, releases the address and removes the lease | none |
| DECLINE | Removes the lease and releases the address | none |
| INFORM | Returns the options without lease times to a client that has its own address | ACK; none without a client address |

A REQUEST is refused with a NAK when it names no address, when the address is
leased to another MAC, when the renewal fails, or when the specific address
cannot be allocated. The requested address is option 50, else `ciaddr`.

The allocator is called with the MAC address as the device ID. Under gatewayd
a specific address is granted only when the control plane already holds it for
the same device, and a renewal only while it still does.

### Options sent

| Option | Field of `DHCPOptions` |
|--------|------------------------|
| 1 Subnet mask | `SubnetMask` |
| 3 Router | `Router` |
| 6 DNS servers | `DNS` |
| 12 Hostname | `Hostname` |
| 15 Domain name | `DomainName` |
| 26 Interface MTU | `MTU` |
| 42 NTP servers | `NTPServers` |
| 51 Lease time | `LeaseTime` (not for INFORM) |
| 58 Renewal time, T1 | `RenewalTime` (not for INFORM) |
| 59 Rebinding time, T2 | `RebindTime` (not for INFORM) |

An empty field sends no option. A NAK carries none of these.
`UpdateInterfaceOptions` replaces an interface's options while the server runs.

## Network boot

`PXEPlugin` acts on a request whose vendor class (option 60) starts with
`PXEClient` or that carries a client architecture (option 93). It returns
every other reply unchanged.

The boot file is chosen in this order:

1. `IPXEScript`, for a client that already runs iPXE (user class, option 77,
   is `iPXE`). Without it such a client would load the firmware again.
2. The entry of `ArchitectureFilters` for the client's architecture. A client
   without option 93 counts as x86 BIOS (0).
3. `BootFileName`.

The plugin sets `siaddr` and option 66 to `NextServer`, and the `file` field
and option 67 to the boot file.

gatewayd fills these in when its `pxe:` section serves the same interface: the
next server is the interface's address, the filters are the iPXE firmware
names by architecture, and the script is the boot server's `/boot.ipxe`.

| Code | Constant | Architecture |
|------|----------|--------------|
| 0 | `PXEArchIntelX86` | Intel x86 BIOS |
| 1 | `PXEArchNECPC98` | NEC/PC98 |
| 2 | `PXEArchEFIItanium` | EFI Itanium |
| 3 | `PXEArchDECAlpha` | DEC Alpha |
| 4 | `PXEArchArcX86` | Arc x86 |
| 5 | `PXEArchIntelLeanClient` | Intel Lean Client |
| 6 | `PXEArchEFIIA32` | EFI IA32 |
| 7 | `PXEArchEFIX8664` | EFI x86-64 |
| 8 | `PXEArchEFIXscale` | EFI Xscale |
| 9 | `PXEArchEFIBC` | EFI Byte Code |
| 10 | `PXEArchARMUEFI32` | ARM 32-bit UEFI |
| 11 | `PXEArchARMUEFI64` | ARM 64-bit UEFI |
| 12 | `PXEArchPowerPCOpenFirmware` | PowerPC Open Firmware |
| 13 | `PXEArchPowerPCePAPR` | PowerPC ePAPR |
| 14 | `PXEArchPowerPCOPAL` | POWER OPAL v3 |
| 15 | `PXEArchX8664HTTP` | x86-64 UEFI HTTP |
| 16 | `PXEArchX8632HTTP` | x86 UEFI HTTP |
| 25 | `PXEArchRISCVUEFI32` | RISC-V 32-bit UEFI |
| 27 | `PXEArchRISCVUEFI64` | RISC-V 64-bit UEFI |
| 29 | `PXEArchRISCVUEFI128` | RISC-V 128-bit UEFI |

An embedder sets the same values per interface:

```go
dhcp.InterfaceConfig{
    // Name, Address, PoolID, Options ...
    PXE: &dhcp.PXEOptions{
        NextServer:   net.ParseIP("192.0.2.10"),
        BootFileName: "undionly.kpxe",
        ArchitectureFilters: map[uint16]string{
            dhcp.PXEArchEFIX8664: "ipxe.efi",
        },
        IPXEScript: "http://192.0.2.10:8069/boot.ipxe",
    },
}
```

## Leases

A DISCOVER records an active lease; the REQUEST that follows renews it. A
lease is removed on RELEASE, on DECLINE and by `ReleaseLease`. `ListLeases`
returns the leases that have not expired. An expired lease stays in the store
until `ExpireLeases` is called or the client asks again; the server has no
timer for it.

Leases live in the process's memory. After a restart a client's REQUEST goes
to the allocator, which decides whether the client may keep the address.

`LeaseState` is `LeaseStateActive`, `LeaseStateExpired`, `LeaseStateReleased`
or `LeaseStateDeclined`.

## Go interface

`CoreDHCPServer` implements `Server`:

```go
type Server interface {
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
    Running() bool
    GetLease(mac net.HardwareAddr) (*Lease, bool)
    GetLeaseByIP(ip netip.Addr) (*Lease, bool)
    ListLeases() []*Lease
    ReleaseLease(mac net.HardwareAddr) error // ErrLeaseNotFound if none
    Stats() ServerStats
}
```

There is no wire API for DHCP. Pools and allocations are in the
[IPAM API](../ipam/api-reference.md).

`ServerStats` holds the start time, packets received and sent, a counter for
each message type (DISCOVER, OFFER, REQUEST, ACK, NAK, RELEASE, DECLINE,
INFORM), errors and active leases.

## Errors

| Error | Meaning |
|-------|---------|
| `ErrNilConfig`, `ErrNoInterfacesConfigured`, `ErrInvalidInterface`, `ErrPoolIDRequired`, `ErrIPAMBackendInvalid` | The server configuration is not valid |
| `ErrNilIPAMAllocator` | `NewCoreDHCPServer` was given no allocator |
| `ErrServerAlreadyRunning`, `ErrServerNotRunning` | `Start` or `Stop` in the wrong state |
| `ErrInterfaceOperation` | Starting one interface failed; carries the interface and the cause |
| `ErrInvalidNextServer`, `ErrInvalidBootFile` | The PXE options are not valid |
| `ErrNoPoolForZone`, `ErrAmbiguousZonePool` | `ResolvePoolForZone` found no pool, or several, for the zone |
| `ErrLeaseNotFound`, `ErrInvalidMAC` | `ReleaseLease` has no lease, or no MAC, to work on |
| `ErrPluginClosed` | The plugin is already closed |

`IsLeaseError`, `IsValidationError`, `IsServerError` and `IsPoolError`
classify an error.

## See Also

- [README](README.md) — Service overview
- [Configuration](configuration.md) — Configuration reference
- [CLI Usage](cli-usage.md) — Reading pools and allocations
