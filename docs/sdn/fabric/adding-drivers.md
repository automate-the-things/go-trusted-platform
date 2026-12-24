# Adding Switch Vendor Drivers

> **Status: REFERENCE** · Last verified: 2026-12-23
> How to write a switch vendor driver for `pkg/sdn/fabric`.

A vendor driver is a package under `pkg/sdn/fabric/` that implements the
`fabric.Driver` interface and registers a factory for its vendor name. The
Cisco Nexus driver, `pkg/sdn/fabric/nexus`, is the one to copy from.

## The Nexus driver

| File | Holds |
|------|-------|
| `driver.go` | Registration, the SSH connection and the `Driver` methods |
| `commands.go` | Functions that return the NX-OS commands for one operation |
| `parser.go` | Parsing of `show` output, so that a converged port is left alone |
| `errors.go` | The driver's typed errors |

It authenticates with the SSH key at `ssh-key-path` and accepts only a host
key that is already pinned. Commands go through its `Executor` interface
(`Execute`, `ExecuteBatch`), which tests replace with `NewDriverWithExecutor`.

## Step 1: Implement the interface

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
| `Connect(ctx)` | Open the connection to `config.MgmtIP` |
| `Close()` | Release it |
| `Ping(ctx)` | Report whether the connection is alive |
| `EnsureVLAN(ctx, vlan, name)` | Create the VLAN if it does not exist |
| `EnsureLAG(ctx, lag)` | Configure the link aggregation group with the members on this switch |
| `SetPortAccess(ctx, port, vlan, mtu)` | Access mode on `vlan`, and bring the port up |
| `SetPortTrunk(ctx, port, allowed, native, mtu)` | Trunk carrying exactly `allowed`, with `native` as native VLAN (`0` for none), and bring the port up |
| `DisablePort(ctx, port)` | Shut the port down administratively |

An `mtu` of `0` leaves the port's MTU as it is. Every operation is idempotent:
applied a second time, it changes nothing.

## Step 2: Return typed errors

Return the driver's own error types. The manager wraps a failed operation in
`fabric.ErrDriverOperation` and a failed `Connect` in
`fabric.ErrDriverConnect`, so the driver does not wrap them again.

## Step 3: Import the package

`init` runs only in a program that imports the package. The program that
builds the fabric manager needs a blank import of each driver it uses:

```go
import _ "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/fabric/nexus"
```

No binary in this repository does this today (see
[README](README.md#status)). A vendor without a registered driver is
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

## Step 4: Test and document it

```bash
go test ./pkg/sdn/fabric/...
```

Cover each operation twice, once against a port that needs the change and once
against one already in the requested state. Add the vendor name to the
`vendor` row in [configuration.md](configuration.md#switches).

## See Also

- [README](README.md): the fabric manager and its port classes
- [Configuration](configuration.md): the `sdn.fabric` section
- [API reference](api-reference.md): `Manager`, `Driver`, types and errors
