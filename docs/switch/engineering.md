# Managed Switch Provisioning — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/switch/`, `pkg/webservice/v1/rest/switch/`, `pkg/api/daemon/switch_grpc_service.go`, `pkg/api/daemon/quic_switch.go`, `sdk/go/services/switch/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

This page is the working reference for changing the feature.

---

## 1. Package layout

The Go package is `switchmgmt`, not `switch` — `switch` is a keyword. The
directory is `pkg/switch/`. Importers alias it:
`switchmgmt "github.com/jeremyhahn/go-trusted-platform/pkg/switch"`.

| File | Holds |
|---|---|
| `types.go` | `Configurator`, `Manager`, `SSHExecutor`, `Config`, `VLANConfig`, `PortConfig`, `SwitchVendor`, `ConfigureResult` |
| `sdk/go/wire/switchwire/port.go` | `PortStatus`, `PortMode` — the wire type the REST handlers return and the SDK client decodes |
| `service.go` | `Service`, `NewService`, `Service.Manager`, `Service.Close` |
| `factory.go` | `ConfiguratorFactory`, `configuratorRegistry`, `NewConfigurator` |
| `manager_factory.go` | `ManagerFactory`, `managerRegistry`, `NewManager` |
| `ssh_manager.go` | `sshManager`, `newSSHManager`, `newSSHManagerWithExecutor`, `newSSHManagerWithDialer`, `openExecutor`, `sessionExecutor`, `hostKeyOwner`, `buildConfigCommands`, `batchCommands`, `validateSSHManagerConfig`, all output parsers |
| `transport/transport.go` | `Transport`, `Session`, `Target`, `Result`, `Register`, `Get` |
| `transport/ssh.go` | `SSH`, the SSH transport, `loadSSHKey`, `newKnownHostsStore` |
| `transport/errors.go` | The 8 typed errors of a transport |
| `transport/transporttest/` | `Conformance`, the suite every transport passes, and `SSHSwitch`, an SSH server that acts as a switch (`NewSSHSwitch`, or `NewSSHSwitchOffering` for chosen algorithms) |
| `cisco_nexus.go` | `ciscoNexusConfigurator`, `GenerateVLANCommands`, `GeneratePortCommands`, `ExpandPortRange`, `validateConfig`, `ValidateVLANConfig`, `ValidatePortConfig`, `containsError`, `joinInts` |
| `noop.go` | `NewNoopConfigurator` |
| `noop_manager.go` | `NewNoopManager` |
| `memory_manager.go` | `NewMemoryManager`, the in-memory driver |
| `port_name.go` | `ValidatePortName` |
| `errors.go` | 16 typed errors |

## 2. Exported surface

### 2.1 Interfaces

```go
type Configurator interface {
    ConfigureVLANs(ctx context.Context, vlans []VLANConfig) error
    ConfigurePorts(ctx context.Context, ports []PortConfig) error
    Configure(ctx context.Context, config *Config) error
    Verify(ctx context.Context, config *Config) error
    Close() error
}

type Manager interface {
    SetPortVLAN(ctx context.Context, port string, vlanID uint16) error
    GetPortVLAN(ctx context.Context, port string) (uint16, error)
    GetPortStatus(ctx context.Context, port string) (*switchwire.PortStatus, error)
    ListPorts(ctx context.Context) ([]*switchwire.PortStatus, error)
    EnablePort(ctx context.Context, port string) error
    DisablePort(ctx context.Context, port string) error
    Close() error
}

type SSHExecutor interface {
    Execute(ctx context.Context, command string) (string, error)
    Close() error
}
```

`pkg/switch/transport` holds the interfaces under the drivers:

```go
type Transport interface {
    Open(ctx context.Context, target Target) (Session, error)
}

type Session interface {
    Execute(ctx context.Context, commands []string) ([]Result, error)
    Close() error
}
```

`Execute` gives one `Result` for each command, in order. A command that the
switch refuses has its error in `Result.Err`, and the next command still runs.
The error of `Execute` itself means that the context ended between commands;
the results so far come with it.

### 2.2 Constructors and factories

| Symbol | Signature | Notes |
|---|---|---|
| `NewService` | `([]Config, *slog.Logger) (*Service, error)` | One `Manager` per config. On any failure it closes the managers already built before returning. |
| `NewManager` | `(*Config, *slog.Logger) (Manager, error)` | **A nil config returns `NewNoopManager()`, not an error.** |
| `NewConfigurator` | `(*Config, *slog.Logger) (Configurator, error)` | **A nil config returns `NewNoopConfigurator()`, not an error.** |
| `transport.Get` | `(string) (Transport, error)` | `ErrUnknownTransport{Name}` for a name that is not registered |
| `transport.Register` | `(string, Transport) error` | `ErrAlreadyRegistered{Name}` for a name in use, `ErrInvalidRegistration` for an empty name or a nil transport |
| `NewNoopManager` | `() Manager` | Every method returns nil / zero values |
| `NewMemoryManager` | `(*Config) (Manager, error)` | Ports seeded from `Config.Ports` |
| `NewNoopConfigurator` | `() Configurator` | Every method returns nil |

No functional options exist in this package. Everything is configured through `Config`.

`Service.Manager(name)` returns `ErrManagerNotFound{Name}` for an unknown name.
`Service.Close()` closes every manager and returns the **first** error while
still attempting the rest.

### 2.3 Command generation and parsing helpers (exported)

| Symbol | Signature | Used in production? |
|---|---|---|
| `GenerateVLANCommands` | `([]VLANConfig) []string` | yes — `ciscoNexusConfigurator.ConfigureVLANs` |
| `GeneratePortCommands` | `([]PortConfig) ([]string, error)` | yes — `ciscoNexusConfigurator.ConfigurePorts` |
| `ExpandPortRange` | `(string) ([]string, error)` | yes — port command generation and `Verify` |
| `ValidateVLANConfig` | `(VLANConfig) error` | **no — test-only** |
| `ValidatePortConfig` | `(PortConfig) error` | yes — `GeneratePortCommands`, for every port |

`ValidateVLANConfig` is exported and has **no non-test caller**. Nothing in the construction or configuration path enforces the
1–4094 VLAN-id range it implements; `GenerateVLANCommands` emits whatever ids it
is given. If you want that check, call it; do not assume the framework does.
`ValidatePortConfig` *is* enforced: `GeneratePortCommands` calls it for every
port before generating any command and returns `ErrPortConfigFailed{Port}` on
the first failure, so the trunk-needs-VLANs, access-needs-a-VLAN, native-VLAN
and MTU rules (§9) hold on the bootstrap path. It checks `access_vlan >= 1` but
not the 4094 upper bound.

### 2.4 Types

```go
type Config struct {
    Name           string       `yaml:"name"`
    Vendor         SwitchVendor `yaml:"vendor"`
    Host           string       `yaml:"host"`
    Port           int          `yaml:"port"`
    User           string       `yaml:"user"`
    Password       string       `yaml:"password,omitempty" secret:"true"`
    SSHKey         string       `yaml:"ssh_key,omitempty"`
    Transport      string       `yaml:"transport,omitempty"`
    KnownHostsPath string       `yaml:"known_hosts_path,omitempty"`
    VLANs          []VLANConfig `yaml:"vlans"`
    Ports          []PortConfig `yaml:"ports"`
}
```

`switchwire.PortStatus` carries `Port`, `Mode` (`PortModeAccess` / `PortModeTrunk`),
`AccessVLAN uint16`, `TrunkVLANs []uint16`, `NativeVLAN uint16` (from
`Trunking Native Mode VLAN:`), `Enabled`, `LinkUp`, `Description`. Every
transport carries `native_vlan` (gRPC/QUIC/Unix `SwitchPortStatus.native_vlan`
field 8, REST and the Go SDK through the JSON struct, MCP `switch_port_status`). `ConfigureResult` (`VLANsCreated`, `PortsConfigured`,
`Warnings`) is declared and **never constructed or returned** by any method.

Vendors: `VendorCiscoNexus = "cisco-nexus"`, `VendorNoop = "noop"`,
`VendorMemory = "memory"` (port state in memory, seeded from the config's
ports; its configurator is the noop one). That is the complete set.

## 3. SSH: what the transport actually requires

Both drivers call `openExecutor`, which gives the `Config` to the transport it
names as a `transport.Target`. With no `transport`, or with `ssh`, that is the
SSH transport:

```
openExecutor(ctx, config)
  config == nil                 → ErrNilConfig{}
  transport.Configured(config.Transport)
                                → ErrUnknownTransport{Name}, after the switch's name
  .Open(ctx, Target{Host, Port, User, KeyPath: SSHKey,
                    KnownHostsPath, PinOwner: Name-or-Host})
    KeyPath == ""               → ErrInvalidTarget{Field:"ssh_key", Reason:"must be set"}
    KnownHostsPath == ""        → ErrInvalidTarget{Field:"known_hosts_path",
                                    Reason:"must be set; switch SSH requires pinned host keys"}
    loadSSHKey  → os.ReadFile → secure.NewBufferFromBytes → keys.ParsePEM
                                → ErrKeyLoad{Path, Cause}
    newKnownHostsStore(filepath.Dir(KnownHostsPath)) → filestorage.New → knownhosts.NewBackendStore
                                → ErrPinStore{Path, Cause}
    no pin for PinOwner and Host → ErrNoPin{Host, Owner, Cause}; nothing is dialed
    session.Dial{Host, Port, User, Key, HostKeyScope: scope.Service,
                 HostKeyOwner: PinOwner, KnownHostsStore}
                                → ErrConnectionFailed{Host, Cause}
```

`openExecutor` returns each error of the transport inside
`ErrSSHConnectionFailed{Host, Cause}`. It gives `ErrInvalidTarget` as
`ErrInvalidConfig` with the same field and reason, and `ErrConnectionFailed` as
its cause, because the host is named already.

Four facts that are easy to get wrong:

1. **`Config.Password` is never read by the SSH path.** There is no password
   authentication. The field exists and is carried through config.
2. **`known_hosts_path` names a file, but the store is rooted at its
   *directory*.** `newKnownHostsStore` does `filepath.Dir(path)` and builds a
   file-backed store there. A flat OpenSSH `known_hosts` file is not consumed:
   *"the known_hosts API … expects per-pin envelopes"*, written by the xkms
   tooling.
3. **Key ownership transfers on success.** `session.Dial` takes the key; on
   every error path the caller calls `key.Destroy()`. If you add a failure
   branch, destroy the key.
4. **Host-key pins are addressed by `scope.Service` and owned by
   `Name`-or-`Host`.** `pkg/sdn/fabric/nexus` uses the same scope with the
   fabric switch's `ID` as the owner, so the two share a pin only when the
   names are equal. Changing `Config.Name` changes the pin owner and invalidates the pin.

**FIPS-only mode** (`GODEBUG=fips140=only`): the connection needs a switch that
offers a NIST curve (`ecdh-sha2-nistp256`, `-nistp384` or `-nistp521`) and
AES-CTR. With a switch that offers only X25519 (`curve25519-sha256`) or only
ChaCha20-Poly1305 the connection is refused. It is also refused by a switch
that offers `mlkem768x25519-sha256` or AES-GCM beside the others: the client
prefers these two and then cannot use them, so turn them off on the switch.
Each refusal is `ErrConnectionFailed`, and no credential and no command is
sent. `transport/ssh_fips_test.go` checks this.

## 4. The password/key validation contradiction

Two validators exist and they disagree:

| Validator | Called from | Requires |
|---|---|---|
| `validateSSHManagerConfig` | `newSSHManager` (the `Manager` path) | `Host`, `User`, and **`SSHKey` *or* `Password`** |
| `validateConfig` | `newCiscoNexusConfigurator` (the `Configurator` path) | `Host`, `User`, and **`SSHKey`** |

The SSH transport, which both paths eventually use, requires `SSHKey` **and**
`KnownHostsPath`.

Consequence: a switch configured with `user` + `password` and no `ssh_key`
**constructs a `Manager` successfully** and then fails on the first port
operation with `ssh connection failed to <host>: switchmgmt: invalid config:
field ssh_key: must be set`. Neither validator checks `KnownHostsPath` at all,
so a key-only config also constructs and fails at first use.

The operation still fails closed, but the config error shows up only at the
first port operation, not at startup.

## 5. Invariants

1. **Connections are lazy, reused and serialised per switch.** `ensureConnected`
   returns immediately if a connection is cached; otherwise it dials and caches.
   `sshManager` serialises connection set-up, every operation and `Close`
   through a one-slot context-aware semaphore: two first calls dial once, and a
   queued call whose context ends before it runs sends nothing. `Close` takes
   and closes the live connection **before** it waits for the slot, so an
   operation stalled on the switch returns an error instead of holding the slot
   forever. `Close` also cancels a dial in flight, and it is final: every later
   call fails and nothing dials again. A command that fails outside `Close`
   drops the connection; the next call dials a new one, and the failed command
   is never replayed. Callers do not serialise per switch.
2. **`Manager` methods are single-operation.** No retries, no backoff, no
   polling loops.
3. **Runtime commands do not persist.** `buildConfigCommands` wraps interface
   commands with `configure terminal` … `end` and nothing else, and
   `batchCommands` joins them with ` ; ` into one SSH command.
   **Bootstrap** commands (`GenerateVLANCommands`, `GeneratePortCommands`) end
   with `exit` then `copy running-config startup-config` and **do** persist.
4. **The output of every configuration command is checked.** `SetPortVLAN`,
   `EnablePort` and `DisablePort` send one batch and call `containsError` once
   on its combined output. `ConfigureVLANs` and `ConfigurePorts` send one
   command at a time, check each response and stop at the first hit. `GetPortVLAN`,
   `GetPortStatus` and `ListPorts` do not — they parse instead.
5. **`Configure` is not transactional.** VLANs are applied fully before ports
   begin; a failure leaves the switch partially configured with no rollback.
   `Verify` is a separate, explicit call and `Configure` never invokes it.
6. **`Configure` skips empty sections.** No VLANs configured means no VLAN
   commands are sent; the same for ports.
7. **Port ranges expand client-side.** `ExpandPortRange("Eth1/3-5")` yields
   `["Eth1/3","Eth1/4","Eth1/5"]`. A name with no `/` (e.g. `mgmt0`) and a name
   with `/` but no `-` are returned unchanged in a one-element slice. The
   generated command list therefore has one `interface` block per physical
   port, not one per range.
8. **The VLAN bound is 4094 and it is enforced in three places** — the CLI
   (`ErrInvalidVLANID`), REST (`ErrInvalidVLANID`) and the gRPC servicer
   (`codes.InvalidArgument`), which QUIC, MCP and embedded call. Zero
   is rejected everywhere as "missing". `Manager.SetPortVLAN` itself does
   **not** range-check; the bound is a transport-layer contract.
9. **Port names are validated before they reach a command.** Every
   `sshManager` call that takes a port (`SetPortVLAN`, `GetPortVLAN`,
   `GetPortStatus`, `EnablePort`, `DisablePort`) runs `ValidatePortName`
   (`pkg/switch/port_name.go`) first: at most 64 bytes, a letter, up to 31
   more letters or `-`, digits, up to three `/digits` groups and one optional
   `.subinterface` (e.g. `Eth1/3`, `GigabitEthernet1/0/1.100`). Anything else
   (spaces, newlines, ranges, `;`) fails with `ErrInvalidConfig` on field
   `port` and sends nothing. See [architecture.md](architecture.md) §5.4.
10. **`Service` keys on `Name`, falling back to `Host`, and refuses
    collisions.** `NewService` fails with `ErrInvalidConfig` on field `name`
    for an entry with neither name nor host and for two entries with the same
    identity. Nothing collapses silently.

## 6. Error semantics

### 6.1 Typed errors (`pkg/switch/errors.go`)

| Error | Fields | Returned when |
|---|---|---|
| `ErrNilConfig` | — | `openExecutor` or `Configure`/`Verify` got a nil config |
| `ErrInvalidConfig` | `Field`, `Reason` | Config validation in both validators; a malformed port name (`ValidatePortName`); a missing or duplicate switch identity (`NewService`); a bad mode, a duplicate port or a VLAN out of range in the `memory` driver |
| `ErrSSHConnectionFailed` | `Host`, `Cause` | The transport opened no session: dial, key load, known-hosts store, or no pinned host key. `Unwrap` → cause |
| `ErrSwitchConnectionFailed` | `Host`, `Cause` | Declared; **no non-test caller** |
| `ErrCommandFailed` | `Command`, `Output`, `Cause` | `sessionExecutor.Execute` non-zero exit, or no result from the transport; `Output` carries stderr |
| `ErrSSHCommandFailed` | `Command`, `Output`, `Cause` | `Manager` command failure, and the wrapped cause inside `ErrPortVLANSetFailed` |
| `ErrSSHParseOutputFailed` | `Command`, `Output`, `Reason` | Any parser failure. `Output` holds the raw switch output, but `Error()` prints only the command and the reason |
| `ErrPortVLANSetFailed` | `Port`, `VLANID`, `Cause` | `SetPortVLAN` |
| `ErrVLANConfigFailed` | `VLANID`, `Cause` | `ConfigureVLANs` — note `VLANID` is always `0` here, the code does not attribute the failing VLAN |
| `ErrPortConfigFailed` | `Port`, `Cause` | `ConfigurePorts` command failure — `Port` is `""` there for the same reason; `GeneratePortCommands` validation failure — `Port` is the failing port spec |
| `ErrUnsupportedVendor` | `Vendor` | Vendor absent from either registry |
| `ErrVerificationFailed` | `Details` | `Verify` could not find a VLAN or interface in switch output |
| `ErrInvalidPortRange` | `Port`, `Reason` | `ExpandPortRange` — empty spec, unparseable bound, or start > end |
| `ErrPortNotFound` | `Port` | The `memory` driver, for a port not in its config; **never returned by the SSH driver** — see §8 |
| `ErrVLANNotFound` | `VLANID` | Declared; **no non-test caller** |
| `ErrManagerNotFound` | `Name` | `Service.Manager` on an unregistered name |

Every error carrying a `Cause` implements `Unwrap`, so `errors.Is`/`errors.As`
reach the underlying failure.

### 6.2 Transport mapping

| Layer | Not found | Invalid input | Service absent | Other failure |
|---|---|---|---|---|
| REST (`pkg/webservice/v1/rest/switch/`) | 404 `ErrSwitchNotFound`; `ErrPortOperationFailed` via `handlePortError` on every port operation, matching `ErrPortNotFound` through wrapping | 400 `ErrMissingSwitchName`, `ErrMissingPortName`, `ErrInvalidRequestBody`, `ErrMissingVLANID`, `ErrInvalidVLANID`; `ErrInvalidConfig` for a malformed port name | 503 from the `requireService` catch-all on the web listener; 404 on the daemon listener, which mounts no switch routes | 500 `ErrPortOperationFailed`, `ErrListPortsFailed` |
| gRPC (`switch_grpc_service.go`) | `codes.NotFound` via `mapSwitchError` / `mapPortError` | `codes.InvalidArgument` `"switch_name is required"` / `"port_name is required"`, a malformed port name, `vlan_id` zero or above 4094 | `codes.Unavailable`, reason `SERVICE_NOT_CONFIGURED` (`switchNotConfigured`) | `codes.Internal` |
| QUIC (`quic_switch.go`) | the gRPC servicer's code, mapped by `grpcDelegateCodeToQUICStatus` (`StatusNotFound`), in `ErrQUICOperationFailed` | the servicer's code (`StatusInvalidArgument`); `StatusInvalidRequest` on decode failure or an empty payload | the servicer's `Unavailable` (`StatusUnavailable`); a handler with no servicer set answers `ErrQUICServiceUnavailable{Service:"switch"}`, also `StatusUnavailable` | the servicer's code (`StatusInternalError`), in `ErrQUICOperationFailed` |
| MCP (`switch_tools.go`) and embedded (`dispatch.go`) | the gRPC servicer's code, passed through | the gRPC servicer's code; MCP also refuses an argument the request does not declare as `InvalidArgument` | the servicer's `Unavailable`; an MCP provider with no servicer answers `ErrSwitchNotConfigured`, also `Unavailable`; an embedded registry with no servicer leaves the methods unregistered (`Unimplemented`) | the gRPC servicer's code |
| SDK `Client.Switch()` | the transport's gRPC code | same | same | same |
| SDK (`sdk/go/services/switch/`, REST only) | `ErrUnexpectedStatus{StatusCode, Body}` | same | same | `ErrListPortsFailed`, `ErrGetPortStatusFailed`, `ErrSetPortVLANFailed`, `ErrEnablePortFailed`, `ErrDisablePortFailed` |

**`ErrServiceNil` is declared in the REST error set and never returned** — the
nil-service case is handled one level up by `requireService`, which never
constructs the handlers at all.

### 6.3 Fail-closed paths

| Path | Behaviour |
|---|---|
| Host-key verification | **Fail-closed, no TOFU.** No `known_hosts_path`, or no pin for the switch ⇒ nothing is dialed. |
| Missing SSH key | Refuse to dial. |
| Unknown vendor | `ErrUnsupportedVendor`; `NewService` aborts and closes what it built. |
| Unknown transport | `transport.ErrUnknownTransport` from `NewManager` and `NewConfigurator`, for every vendor, so the daemon does not start. A bootstrap configuration is refused when it is checked. A fabric's driver refuses it when it is made, and `FabricConfig.Validate` does not look it up ([sdn/fabric/engineering.md](../sdn/fabric/engineering.md#the-nexus-driver)). |
| Unregistered switch name | `ErrManagerNotFound` → 404 / `codes.NotFound` / `StatusNotFound`. |
| VLAN out of range | Rejected on every transport before reaching the driver. |
| Any command output matching `containsError` | The operation returns an error. Bootstrap stops there and sends no further command; a runtime batch has already been sent whole. |
| Service not wired | 503 (404 on the daemon REST listener) / `Unavailable` / `StatusUnavailable` / MCP and embedded `Unavailable` (the gRPC servicer's), plus a startup warning and a `Configured: false` entry on `GET /api/v1/platform/service-registry`. |

**One path fails open**: `NewManager(nil, …)` and `NewConfigurator(nil, …)`
return no-op implementations that silently succeed. That is intentional for
"no switch configured", and it means a nil config is indistinguishable from a
working switch at the call site.

## 7. Adding a vendor

Two map entries and one factory. Nothing else changes.

```go
// pkg/switch/types.go
const VendorAristaEOS SwitchVendor = "arista-eos"

// pkg/switch/manager_factory.go
var managerRegistry = map[SwitchVendor]ManagerFactory{
    VendorCiscoNexus: newSSHManager,
    VendorAristaEOS:  newAristaEOSManager,
    VendorNoop:       newNoopManagerFactory,
    VendorMemory:     newMemoryManagerFactory,
}
```

Rules:

1. **Reuse `sshManager` if the CLI dialect matches.** It already serves Cisco
   IOS, IOS-XE, NX-OS and Arista EOS commands; a new identifier that maps to
   `newSSHManager` costs one line. Write a new driver only when the commands or
   the output format genuinely differ.
2. **A new driver implements `Manager`, and separately `Configurator` if it
   needs bootstrap setup.** The two registries are independent — a vendor may
   appear in one and not the other, and `NewConfigurator` will return
   `ErrUnsupportedVendor` for a vendor that only has a `Manager`.
3. **Go through the transport.** Do not open your own SSH connection: the
   enclave key handling and host-key pinning live in `pkg/switch/transport`,
   and re-implementing them re-introduces the TOFU hole. A test in `pkg/arch`
   refuses a driver that opens a connection. To reach a switch another way, add
   a transport (§7.1).
4. **Take an injectable executor for tests.** Follow
   `newSSHManagerWithExecutor` / `newCiscoNexusWithExecutor`.
5. **Emit your own parse errors as `ErrSSHParseOutputFailed`** with the raw
   output in `Output`, and a `Reason` that names what was not found: the message
   an operator sees has the command and the reason only.
6. **Populate `Description` in `GetPortStatus`** if your dialect exposes it. The
   Cisco path does not ([architecture.md](architecture.md) §6).
7. **Return `ErrPortNotFound` when the port does not exist.** REST maps it to
   404 on every port operation, and gRPC maps it to `NotFound` in
   `GetPortStatus`. The Cisco driver never returns it; the `memory` driver does.

### 7.1 Adding a transport

A transport is one package and one registration. No driver changes, and the
drivers of this package and of the fabric can all use it.

```go
// Package example reaches a switch over its example interface.
package example

func init() {
    if err := transport.Register("example", &exampleTransport{}); err != nil {
        panic(err)
    }
}

func (t *exampleTransport) Open(ctx context.Context, target transport.Target) (transport.Session, error)
```

Import the package for its registration in the binary that uses it, and name
it in the switch's `transport` setting.

Rules:

1. **Prove the switch before you send a credential, and encrypt the
   connection.** When either is not possible, `Open` returns an error and no
   session. There is no setting that turns this off.
2. **Pass `transporttest.Conformance`.** It asks for both, and for the order of
   the results, the errors and `Close`. A transport that fails it is not
   registered in a release.
3. **Look the pin up under `Target.PinOwner`.** It is the switch's name in this
   package and its `id` in a fabric.
4. **Carry command lines, and nothing else.** A transport knows no VLAN and no
   port. A management interface that takes no command lines needs a driver of
   its own.
5. **Give one result for each command, in order.** A failed command has its
   error in its own result. Whether to go on is the driver's decision.

The name is taken for the whole process: a second registration of it, `ssh`
included, is `ErrAlreadyRegistered`. The validators of §4 still ask for the
settings they ask for now, whichever transport is named.

## 8. Output parsing contract

| Parser | Input command | Extracts |
|---|---|---|
| `parseAccessVLANFromSwitchport` | `show interfaces <port> switchport` | Access VLAN, via `(?i)access\s+mode\s+vlan:\s*(\d+)` |
| `parseSwitchportOutput` | same | `Mode` (operational mode preferred, administrative as fallback), `AccessVLAN`, `TrunkVLANs`, `NativeVLAN` (from `Trunking Native Mode VLAN:`), `Enabled` (from the literal `switchport: enabled`; `GetPortStatus` overwrites it) |
| `parseInterfaceStatusTable` | `show interfaces status`, `show interfaces <port> status` | Per-port `Port`, `Enabled`, `LinkUp`, `Mode`, `AccessVLAN`, `Description` |
| `parseTrunkVLANList` | — | Comma-separated VLAN list. An entry that is not one number, including a range such as `10-20`, is silently dropped |

`parseInterfaceStatusTable` finds the header by searching for a line containing
`port`, `status` and `vlan` (case-insensitive), derives column offsets from it
with `indexOrEnd`, and slices every following line. It skips blank lines and
separator lines (more than half dashes). A missing header is
`ErrSSHParseOutputFailed{Reason:"header line not found"}`. Status words
recognised: `connected` (enabled + link up), `notconnect` / `not connect`
(enabled, link down), `disabled` (neither); **anything else defaults to
`Enabled: true`**. A VLAN column reading `trunk` or `routed` sets
`PortModeTrunk`.

`parseSwitchportOutput` **never returns an error**: it returns whatever it
could extract. `GetPortStatus` therefore takes `Enabled` and `LinkUp` from a
second command, `show interfaces <port> status`, and matches the row by port
name across the long and short forms (`Ethernet1/3` and `Eth1/3`,
`port-channel10` and `Po10`). A port with no row is
`ErrSSHParseOutputFailed`, not `ErrPortNotFound`.

## 9. Configuration

Platform config, `App.SwitchConfigs` in `pkg/app/app.go`:

```yaml
switches:
  - name: core-01
    vendor: cisco-nexus
    host: switch-core-01.example.com
    port: 22
    user: automation
    ssh_key: /etc/trusted-platform/switch/core-01.key
    known_hosts_path: /etc/trusted-platform/switch/known_hosts/core-01
    vlans:
      - id: 100
        name: provisioning
        subnet: 203.0.113.0/24
        description: "Device provisioning VLAN"
      - id: 200
        name: trusted
        subnet: 198.51.100.0/24
    ports:
      - port: Eth1/1-10
        mode: access
        access_vlan: 100
        description: "Provisioning rack 1"
      - port: Eth1/48
        mode: trunk
        vlans: [100, 200]
        description: "Uplink"
```

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `name` | string | no | falls back to `host` | Registry key **and** host-key pin owner |
| `vendor` | string | yes | — | `cisco-nexus`, `noop` or `memory` |
| `host` | string | yes (SSH vendors) | — | |
| `port` | int | no | `22` | Passed to `session.Dial`, which uses 22 when it is zero |
| `user` | string | yes (SSH vendors) | — | |
| `ssh_key` | string | **yes in practice** | — | `validateSSHManagerConfig` will accept `password` instead; the SSH transport will not (§4) |
| `known_hosts_path` | string | **yes in practice** | — | Not checked by either validator; enforced at dial time |
| `transport` | string | no | `ssh` | The registered name of the transport that reaches the switch; an unknown name is refused at start. `ssh` is the only one in this repository |
| `password` | string | no | — | Tagged `secret:"true"`; **not used for authentication** |
| `vlans[]` | list | no | — | No driver built from this block reads it |
| `ports[]` | list | no | — | Read only by the `memory` vendor, which seeds its ports from it |

The bootstrap phase does not read this block. It builds its own `Config` from
the bootstrap configuration's `switch:` block and the network plan
(`buildSwitchConfig` in `pkg/bootstrap/network_plan.go`), so `vlans` and
`ports` here create nothing on a `cisco-nexus` switch.

`vlans[].id`, `.name`, `.subnet`, `.description`; `ports[].port`, `.mode`
(`access` \| `trunk`), `.vlans`, `.access_vlan`, `.native_vlan`, `.mtu`,
`.description`. `ValidatePortConfig` (called by `GeneratePortCommands` for
every port) requires a trunk's native VLAN to be in its allowed list, refuses a
native VLAN on an access port, and bounds the MTU to 1500–9216.

**There are no switch-specific environment variables.**

**Nothing resolves the `secret:"true"` tag on `password`.**
`bootstrap.SecretStructTag` names the tag, and its only reader is the diskless
image build, which refuses a platform config that holds the field as plaintext
(`bootstrap.PlaintextSecretFields`). A secret URI in this field stays a literal
string.

`pkg/config/snapshot.go` redacts any config key whose name contains `password`
(among other hints) to `••••` in the config snapshot returned to the WebUI and
to non-privileged callers.

## 10. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit — SSH driver | `pkg/switch/ssh_manager_test.go` | Every `Manager` method against a mocked `SSHExecutor` |
| Unit — SSH connection life cycle | `pkg/switch/ssh_manager_{cancel,close_dial,concurrency,reconnect,session}_test.go` | Cancellation, `Close` during a dial, serialisation, reconnect after a failure |
| Unit — memory driver and names | `pkg/switch/memory_manager_test.go`, `port_name_test.go`, `service_identity_port_alias_test.go` | Port state, port-name allow-list, switch identity, port-name aliases |
| Unit — drivers over the transport | `pkg/switch/ssh_test.go` | Fail-closed guards and the errors a driver gives for them |
| Unit — commands on the wire | `pkg/switch/wire_commands_test.go` | The exact command lines of every `Manager` and `Configurator` operation, as an SSH server receives them |
| Unit — transport by name | `pkg/switch/transport_config_test.go` | SSH with no setting, an unknown name refused, both drivers over a second transport with the same commands |
| Unit — SSH transport | `pkg/switch/transport/*_test.go` | Conformance, no dial without a pin, key destroyed on every path, registry refusals, the algorithms that work in FIPS-only mode |
| Unit — conformance suite | `pkg/switch/transport/transporttest/conformance_test.go` | Each check of the suite fails for a transport that breaks it |
| Unit — Cisco configurator | `pkg/switch/cisco_nexus_test.go` | Command generation, range expansion, `Verify`, `ValidateVLANConfig`/`ValidatePortConfig` |
| Unit — registries | `pkg/switch/factory_test.go`, `manager_test.go` | Vendor dispatch, nil-config no-op behaviour |
| Unit — no-op | `pkg/switch/noop_test.go` | No-op driver |
| Unit — errors and types | `pkg/switch/errors_test.go`, `types_test.go` | Error formatting, validation |
| Transport | `pkg/webservice/v1/rest/switch/{handlers,router}_test.go`, `pkg/webservice/v1/device/handler_switch_test.go`, `pkg/cli/commands/switch/switch_test.go`, `sdk/go/services/switch/client_test.go`, `pkg/api/daemon/switch_rest_daemon_test.go` | Routing, encoded port names, device-activation integration, CLI, SDK |

**Fault-injection seam:** `SSHExecutor`. `newSSHManagerWithExecutor`,
`newSSHManagerWithDialer` and `newCiscoNexusWithExecutor` inject it, so a
driver can be tested without hardware. Above the driver, `Manager` itself is
the seam — `NewNoopManager()` satisfies it.

There is no integration suite against real switch hardware in this repository.

## 11. Observability

- **Logging.** Every command is logged at **Debug** with the full command
  string (`"ssh set port vlan"`, `"ssh get port vlan"`, `"ssh get port status"`,
  `"ssh get port interface status"`,
  `"ssh enable port"`, `"ssh disable port"`, `"ssh list ports"`, `"executing vlan command"`, `"executing port command"`).
  Failures are logged at **Error** by the REST layer and by the gRPC servicer,
  which QUIC, MCP and embedded call, with switch, port and error. No transport
  logs a successful mutation above Debug. `Service.Close` logs a failed manager
  close at Error and continues.
- **Debug logging exposes the CLI session.** It does not log the key or the
  password, but it does log every command sent to the fabric. Treat
  `logging.level: debug` on a control-plane node as sensitive.
- **Metrics.** None. `pkg/switch` declares no counters or gauges.
- **Audit.** None. A VLAN move is not written to an audit record by this
  feature.
- **Health.** `GET /api/v1/platform/service-registry` reports whether the
  switch REST surface was wired, with the reason string
  *"switch service not configured by daemon — REST surface is dark"* when it
  was not. That is the fastest way to tell "no switch configured" from
  "switch unreachable".
- **Never log**: `Config.Password`, the contents of `Config.SSHKey`.

## 12. Related

- [architecture.md](architecture.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/sdn/`](../sdn/) — the virtual datapath, and `pkg/sdn/fabric` for multi-switch fabrics
- [`docs/device/`](../device/) — the activation path that calls `SetPortVLAN`
