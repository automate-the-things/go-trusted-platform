# Switch fabric — Engineering

> **Status: REFERENCE** · Last verified: 2026-12-27
> The Go interface of the fabric manager and how to add a switch driver.

## Go interface

The Go API of `pkg/sdn/fabric`.

Package `github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric`. A Go library: there is no network
API for the fabric manager (see [Status](architecture.md#status)).

### Manager

```go
type Manager interface {
    ApplyFabric(ctx context.Context) error
    ProvisionPort(ctx context.Context, port PortRef) error
    ActivatePort(ctx context.Context, port PortRef, class zone.PortClass) error
    QuarantinePort(ctx context.Context, port PortRef) error
    DisablePort(ctx context.Context, port PortRef) error
    SwitchStatus(ctx context.Context, switchID string) (*SwitchStatus, error)
    Close() error
}

func NewManager(config *FabricConfig, plan *netplan.Plan, logger *slog.Logger) (Manager, error)
func NewManagerWithDrivers(config *FabricConfig, plan *netplan.Plan, logger *slog.Logger,
    drivers map[string]Driver) (Manager, error)
```

`NewManager` validates the configuration, refuses a nil plan (`ErrNilPlan`) and creates a driver per
switch from the registered vendor factories; a vendor with no factory fails as `ErrDriverConnect`
wrapping `ErrDriverNotFound`. The errors are struct types: match them with `errors.As`.
`NewManagerWithDrivers` takes caller-supplied drivers keyed by switch ID.

| Method | Does |
|--------|------|
| `ApplyFabric` | Connects every driver; `EnsureVLAN` for every plan zone (name = zone) on every switch; `EnsureLAG`; the `peer-link` class on every peer-link port; each assigned port's class |
| `ProvisionPort` | `SetPortTrunk([provisioning], native provisioning, 9216)` on the port and its MC-LAG peers |
| `ActivatePort` | The class plan: `SetPortAccess` for `bmc`, `SetPortTrunk` otherwise |
| `QuarantinePort` | `SetPortTrunk([quarantine], native quarantine, 9216)` |
| `DisablePort` | `DisablePort` on the port and its peers |
| `SwitchStatus` | Pings the driver; a failed ping is `Connected: false`, not an error |
| `Close` | Closes every driver and returns the last close error |

`ActivatePort` and `QuarantinePort` act on the MC-LAG peers too. The lifecycle methods do not connect: call
`ApplyFabric`, or connect the drivers, first.

### Driver

```go
type Driver interface {
    Connect(ctx context.Context) error
    Close() error
    Ping(ctx context.Context) error
    EnsureVLAN(ctx context.Context, vlan uint16, name string) error
    EnsureLAG(ctx context.Context, lag LAGConfig) error
    SetPortAccess(ctx context.Context, port PortRef, vlan uint16, mtu int) error
    SetPortTrunk(ctx context.Context, port PortRef, allowed []uint16, native uint16, mtu int) error
    DisablePort(ctx context.Context, port PortRef) error
}

type DriverFactory func(cfg SwitchConfig, logger *slog.Logger) (Driver, error)
func RegisterDriver(vendor string, factory DriverFactory)
func DriverFor(cfg SwitchConfig, logger *slog.Logger) (Driver, error)
```

An `mtu` of 0 leaves the port MTU as it is; a `native` of 0 means no native VLAN. Every method must be
idempotent. The Cisco Nexus driver (`pkg/sdn/fabric/nexus`, vendor `cisco-nexus`) reads the port's
running configuration first and leaves a converged port untouched.

#### Writing a driver

A driver is a package under `pkg/sdn/fabric/<vendor>` that implements `Driver` and registers a
`DriverFactory` from `init`:

```go
func init() {
    fabric.RegisterDriver("vendor-name", NewDriver)
}

func NewDriver(cfg fabric.SwitchConfig, logger *slog.Logger) (fabric.Driver, error)
```

- The registered name is the value of `vendor` in [`switches[]`](configuration.md#switches).
- `init` runs only when a binary imports the package, so the program that builds the manager needs a blank
  import of it.
- `SetPortTrunk` carries exactly `allowed`, and both port setters bring the port up.
- Return the driver's own typed errors. The manager wraps an operation failure in `ErrDriverOperation` and a
  `Connect` failure in `ErrDriverConnect`.
- `pkg/sdn/fabric/nexus` is the reference: `commands.go` builds the CLI commands, `parser.go` reads the
  switch output, and `NewDriverWithExecutor` takes an `Executor` so tests run without a switch.

```bash
go test ./pkg/sdn/fabric/...
```

### Types

| Type | Fields |
|------|--------|
| `FabricConfig` | `Switches`, `Peers`, `LAGs`, `Ports` |
| `PortAssignment` | `PortRef` (inline), `Class zone.PortClass`, `Description` |
| `PortRef` | `SwitchID`, `Port`, `LAGID` |
| `SwitchConfig` | `ID`, `Vendor`, `Model`, `MgmtIP`, `CredentialsRef`, SSH fields |
| `PeerConfig` | `SwitchA`, `SwitchB`, `PeerLinkPorts`, `KeepaliveDest` |
| `LAGConfig` | `ID`, `Members`, `MCLAG`, `ESI`, `LACPMode`, `LACPRate`, `PortChannelID` |
| `SwitchStatus` | `ID`, `Connected`, `Vendor`, `Model`, `MgmtIP` |

### Errors

| Error | When |
|-------|------|
| `ErrNilConfig`, `ErrInvalidFabricConfig`, `ErrInvalidPortRef` | Malformed configuration or port reference |
| `ErrUnknownSwitch` | A switch ID with no declaration or driver |
| `ErrUnknownPortClass`, `ErrDuplicatePort` | Bad port assignment |
| `ErrNilPlan` | Manager built without a plan |
| `ErrPortClassPlan` | The plan cannot realise a class (unknown class, or no zone in it); wraps the netplan error |
| `ErrDriverNotFound`, `ErrDriverConnect` | No factory for a vendor; connect failure |
| `ErrDriverOperation` | A driver call failed; names the switch and operation, wraps the cause |

### Usage

```go
plan := sdnCfg.Plan()           // after sdn.Config.Validate
mgr, err := fabric.NewManager(sdnCfg.Fabric, plan, logger)
if err != nil { … }
defer mgr.Close()

if err := mgr.ApplyFabric(ctx); err != nil { … }

port := fabric.PortRef{SwitchID: "sw-01", Port: "Ethernet1/26"}
_ = mgr.ProvisionPort(ctx, port)                           // enrollment
_ = mgr.ActivatePort(ctx, port, zone.PortClassHypervisor)  // attested
_ = mgr.QuarantinePort(ctx, port)                          // compliance failure
_ = mgr.DisablePort(ctx, port)                             // severe violation
```

## Adding a switch driver

How to write a switch vendor driver for `pkg/sdn/fabric`.

A vendor driver is a package under `pkg/sdn/fabric/` that implements the
`fabric.Driver` interface and registers a factory for its vendor name. The
Cisco Nexus driver, `pkg/sdn/fabric/nexus`, is the one to copy from.

### The Nexus driver

| File | Holds |
|------|-------|
| `driver.go` | Registration, the session over the transport and the `Driver` methods |
| `commands.go` | Functions that return the NX-OS commands for one operation |
| `parser.go` | Parsing of `show` output, so that a converged port is left alone |
| `errors.go` | The driver's typed errors |

It opens no connection of its own: `Connect` gets a session from a transport
of `pkg/switch/transport`, which both driver families share
([switch/engineering.md](../../switch/engineering.md)). SSH authenticates with
the key at `ssh-key-path` and accepts only a host key that is already pinned
under the switch's `id`; a switch without a pin is not dialed. Commands go through its `Executor` interface
(`Execute`, `ExecuteBatch`), which tests replace with `NewDriverWithExecutor`.

`NewDriver` looks the switch's `transport` up and refuses an unknown name with
`transport.ErrUnknownTransport`, as the fabric refuses an unknown vendor.
`FabricConfig.Validate` does not look the name up: `gatewayd` reads the
fabric's configuration too, and a lookup there would link an SSH client into
it. Keep `pkg/sdn/fabric` free of an import of `pkg/switch/transport`.

### Step 1: Implement the interface

```go
package vendor

import (
    "context"
    "log/slog"

    "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric"
)

func init() {
    fabric.RegisterDriver("vendor-name", NewDriver)
}

type driver struct {
    config fabric.SwitchConfig
    logger *slog.Logger
}

// NewDriver is the fabric.DriverFactory of this vendor.
func NewDriver(cfg fabric.SwitchConfig, logger *slog.Logger) (fabric.Driver, error) {
    if logger == nil {
        logger = slog.New(slog.DiscardHandler)
    }
    return &driver{config: cfg, logger: logger}, nil
}

func (d *driver) DisablePort(ctx context.Context, port fabric.PortRef) error {
    // shut port.Port down
    return nil
}

// ... the other Driver methods
```

| Method | What it must do |
|--------|-----------------|
| `Connect(ctx)` | Open a session to `config.MgmtIP` over a transport of `pkg/switch/transport`, with `config.ID` as `PinOwner`. A driver opens no connection of its own: `pkg/arch` `TestSwitchDrivers_OpenNoConnectionThemselves` refuses one |
| `Close()` | Close the session |
| `Ping(ctx)` | Report whether the connection is alive |
| `EnsureVLAN(ctx, vlan, name)` | Create the VLAN if it does not exist |
| `EnsureLAG(ctx, lag)` | Configure the link aggregation group with the members on this switch |
| `SetPortAccess(ctx, port, vlan, mtu)` | Access mode on `vlan`, and bring the port up |
| `SetPortTrunk(ctx, port, allowed, native, mtu)` | Trunk carrying exactly `allowed`, with `native` as native VLAN (`0` for none), and bring the port up |
| `DisablePort(ctx, port)` | Shut the port down administratively |

An `mtu` of `0` leaves the port's MTU as it is. Every operation is idempotent:
applied a second time, it changes nothing.

### Step 2: Return typed errors

Return the driver's own error types. The manager wraps a failed operation in
`fabric.ErrDriverOperation` and a failed `Connect` in
`fabric.ErrDriverConnect`, so the driver does not wrap them again.

### Step 3: Import the package

`init` runs only in a program that imports the package. The program that
builds the fabric manager needs a blank import of each driver it uses:

```go
import _ "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric/nexus"
```

No binary in this repository does this today (see
[Status](architecture.md#status)). A vendor without a registered driver is
`fabric.ErrDriverNotFound`.

The registered name is the value of `vendor` in the configuration:

```yaml
sdn:
  fabric:
    switches:
      - id: switch-01
        vendor: vendor-name
        mgmt-ip: 192.0.2.10
```

### Step 4: Test and document it

```bash
go test ./pkg/sdn/fabric/...
```

Cover each operation twice, once against a port that needs the change and once
against one already in the requested state. Add the vendor name to the
`vendor` row in [configuration.md](configuration.md#switches).
