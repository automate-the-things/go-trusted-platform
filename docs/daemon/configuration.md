# Daemon Configuration

> **Status: REFERENCE** · Last verified: 2026-12-27
> The `daemon:` listen-address keys, the `platformd serve` flags and environment, the top-level node keys, and the keys required at load.

Configuration reference for the Trusted Platform daemon (`platformd serve`).

## Configuration Structure

The daemon's listener configuration comes from three sources, and only these
(the root command's persistent flags select the platform YAML, the data
directories and the PINs and are not listener settings; see
[Node identity, directories and logging](#node-identity-directories-and-logging)):

| Source | What it sets |
|---|---|
| The `daemon:` section of the platform YAML | Where each network transport binds — `daemon.<transport>.bind-host` and `.port`, nothing else |
| `platformd serve` flags | The Unix socket path, which transports run, mTLS, the listen addresses again (they win over the file) |
| `PLATFORMD_*` environment | The listen addresses, between the flags and the file |

```yaml
daemon:
  rest: {bind-host: 127.0.0.1, port: 8443}
  grpc: {bind-host: 127.0.0.1, port: 10443}
  quic: {bind-host: 127.0.0.1, port: 9444}
  mcp:  {bind-host: 127.0.0.1, port: 9445}
```

Those eight keys are the whole `daemon:` schema: the decoder is
`pkg/config/daemon.go` (`SetDaemonListenerDefaults`, `ResolveDaemonListeners`),
and any other key under `daemon:` is not read. Everything else in the
in-process `daemon.Config` (`pkg/api/daemon/config.go`) — socket mode, shutdown
timeout, REST server timeouts and CORS, MCP server name and limits, the
per-service table — is its `DefaultConfig()` value or is derived at startup;
none of it is configurable from the file, the flags or the environment.

## Listen addresses — bind hosts and ports

Where each transport binds is configuration, never a literal in code. The
defaults are **loopback on the canonical ports**; a transport reaches another
interface only when an operator names one. `platformd serve` resolves
exactly the keys above through viper and the listeners consume the resolved
value.

| Layer | Form | Example |
|---|---|---|
| Flag (wins) | `--<transport>-bind-host`, `--<transport>-port` on `platformd serve` | `--grpc-bind-host 0.0.0.0 --grpc-port 10443` |
| Environment | `PLATFORMD_DAEMON_<TRANSPORT>_BIND_HOST`, `PLATFORMD_DAEMON_<TRANSPORT>_PORT` | `PLATFORMD_DAEMON_QUIC_BIND_HOST=::` |
| File | `daemon.<transport>.bind-host`, `daemon.<transport>.port` | above |
| Defaults | `127.0.0.1` and 8443 / 10443 / 9444 / 9445 | — |

Precedence is flag > environment > file > defaults, per field: a file that
sets only a port keeps the default host, a flag that names one transport
changes nothing else, and a flag left alone never shadows the environment or
the file. `bind-host` is a host only — empty means every interface, an IP
literal also picks the address family (`tcp4`/`tcp6`), a hostname is resolved
by the listener. A value outside `1..65535`, or a host carrying a port, stops
startup with `ErrServeStartup{Phase: "daemon listener configuration"}` naming
the field.

Both serve paths apply the resolved section in one place
(`applyDaemonListeners`). With webservices enabled, REST is the webservice's
listener on its own `webservices[].bind-host`, documented in
[`docs/web/engineering.md`](../web/engineering.md).

## `platformd serve` flags

| Flag | Default | Effect |
|---|---|---|
| `--socket-path` | `/run/platformd.sock` | Unix socket path, shared by the Unix and gRPC-over-UDS transports |
| `--enable-rest` | `true` | Daemon REST listener on `daemon.rest`; daemon-only mode, where it requires `--enable-mtls` |
| `--enable-grpc` | `true` | gRPC TCP listener on `daemon.grpc` (gRPC always serves the Unix socket) |
| `--enable-quic` | `true` | QUIC listener on `daemon.quic` |
| `--enable-mcp` | `true` | MCP listener on `daemon.mcp` |
| `--enable-mtls` | `false` | Require client certificates on the network transports |
| `--skip-iam-validation` | `false` | Testing only: every transport accepts unauthenticated requests |
| `--<transport>-bind-host`, `--<transport>-port` | see above | Listen address |
| `--raft-address` | empty | Raft address advertised to peers (`quicbaas.raft-address`) |
| `--raft-listen-address` | empty | Raft transport bind address; empty binds the advertised address (`quicbaas.raft-listen-address`) |

In webservices mode (the platform YAML has a `webservices` list with at least one
entry, or a single `webservice` section) the webservice serves REST and the
daemon's own REST listener stays off, so `--enable-rest` and `daemon.rest` apply
only in daemon-only mode. The Unix socket is created with mode `0660`; its group
is not changed.

### gRPC TCP needs mTLS or platform tokens under embedded quicbaas

The same rule holds for the QUIC listener. A token without scope claims is
authorized on gRPC TCP and QUIC by the IAM policy enforcement point
(`IAMService.PEP().Check`). The embedded quicbaas SDK does not implement that
check — every call answers `ServiceNotConfigured` — so such a daemon would
listen and then fail every scoped call. `daemon.New` refuses the combination at
startup instead, with `ErrEmbeddedPEPUnavailable`:

| Condition | Refused when all hold |
|---|---|
| `--enable-grpc` or `--enable-quic` | at least one is `true` (both are by default) |
| `--enable-mtls` | `false` (the default) |
| Platform tokens | off: no webservice `jwt.platform-token.enabled: true` |
| `--skip-iam-validation` | `false` |
| `quicbaas.transport` | `embedded`, unset, or no `quicbaas:` section |

Any one of these removes the refusal:

- `--enable-mtls`: both transports authorize by client certificate. Every shipped
  launcher (systemd and OpenRC units, the installer, the compose files and the
  devcontainer) passes it.
- `jwt.platform-token.enabled: true` on the primary webservice: platform tokens
  carry their own scope claims. This applies only in webservices mode; daemon-only
  mode bridges no platform-token config, so there mTLS is the only option.
- `--enable-grpc=false --enable-quic=false`, both together: neither listener
  runs (gRPC still serves the Unix socket).
- A remote `quicbaas.transport` (`unix`, `grpc`, `rest`, `quic`): the remote
  SDK answers the check.

The platform builds no local policy engine to replace the check and never falls
back to allow. See [auth architecture](../auth/architecture.md).

## TLS

The network transports carry the daemon TLS identity, provisioned at startup
from the platform CA; there is no certificate or key file setting. TLS is
mandatory: when the identity cannot be provisioned the daemon refuses to start
instead of serving plaintext — REST with `ErrRESTServerStartFailed`, gRPC TCP
and MCP with `ErrTLSConfigFailed`, QUIC with `ErrQUICServerStartFailed` (or
`ErrTransportConstructionFailed` from `New` when the QUIC config carries no
TLS at all). MCP serves HTTPS, TLS 1.3 only, under the same
client-certificate policy as REST and gRPC; see [`api.md`](api.md) §5. The
Unix-domain-socket transport is the single sanctioned non-TLS carve-out — it
is filesystem-permission-scoped, not network-exposed.

## Environment Variables

The environment layer is `PLATFORMD_` + the config key with every `.` and
`-` as `_` (`tpconfig.BindDaemonListenerEnv`, installed by the root command).
Only keys viper already knows — defaults, flags or the file — are read from
the environment.

| Variable | Config Path | Description |
|----------|-------------|-------------|
| `PLATFORMD_DAEMON_REST_BIND_HOST` / `_PORT` | `daemon.rest.bind-host` / `.port` | REST bind host / port |
| `PLATFORMD_DAEMON_GRPC_BIND_HOST` / `_PORT` | `daemon.grpc.bind-host` / `.port` | gRPC bind host / port |
| `PLATFORMD_DAEMON_QUIC_BIND_HOST` / `_PORT` | `daemon.quic.bind-host` / `.port` | QUIC bind host / port |
| `PLATFORMD_DAEMON_MCP_BIND_HOST` / `_PORT` | `daemon.mcp.bind-host` / `.port` | MCP bind host / port |
| `PLATFORMD_QUICBAAS_RAFT_ADDRESS` | `quicbaas.raft-address` | Raft advertised address |
| `PLATFORMD_QUICBAAS_RAFT_LISTEN_ADDRESS` | `quicbaas.raft-listen-address` | Raft bind address |

## Node identity, directories and logging

These keys are at the top level of the platform YAML, not under `daemon:`.

| Key | Default | Meaning |
|-----|---------|---------|
| `hostname` | the operating system's hostname | The node's name in its certificates and in its fully qualified name, `<hostname>.<domain>`. |
| `domain` | none | The node's DNS domain. |
| `hostmaster` | none | The contact email written into the certificates the platform requests. It is not an account. |
| `environment` | the value of `--env` | `dev`, `preprod`, `prod`, `test` or a name of your own. The key in the file wins over `--env`. `test` keeps the CA keys and certificates in memory, so they are lost at a restart; never set it on a real node. |
| `tenant-id` | `default` | The tenant name used until first boot creates the system tenant; the platform then uses the ID of that tenant. |
| `platform-dir` | `trusted-data` in the working directory | Where the platform keeps its data. The `--platform-dir` flag wins. |
| `log-dir` | `trusted-data/log` | Where `platformd` writes its log file. The directory is created when it is missing. The file is emptied at each start. The `--log-dir` flag wins. |
| `debug` | `false` | `true` logs at debug level. Otherwise only errors are logged. The `--debug` flag does the same. |
| `log-format` | `json` | `json` or `text`. Any other value is read as `json`. |
| `debug-secrets` | `false` | `true` writes generated PINs to the debug log. Never set it in production. The `--debug-secrets` flag does the same. |
| `admin-email` | none | The email of the first administrator, whose passkey is enrolled during the [admin claim](../auth/architecture.md). Without it the admin-claim routes are not registered. |

The keys of each web listener (`webservices[]`) are in
[web engineering](../web/engineering.md).

### Which file is loaded

`--config` names the file. Without it, `platformd` reads the first `config.yaml`
it finds in these directories, in this order: `etc/config/<name>` under the
working directory, `<platform-dir>/etc`, `$HOME/.<name>`, the directory of
`--config-dir` (default `/etc/<name>`), and the working directory. `<name>` is the
application name of the build, normally `trusted-platform`. When no `config.yaml`
is found, it looks in the same directories for `config.<env>.yaml`, where `<env>` is
the value of `--env` (default `dev`).

An unknown key in the `network`, `sdn`, `proxy` or `volume` section stops
`platformd`, and so does the retired key `certificate-authority.platform-ca`. In
other sections an unknown key is normally ignored, so check the spelling of a key
that has no effect.

## Heartbeat

A node that is enrolled through ACME can report to the control plane that it is
alive. The keys are in the top-level `heartbeat:` section. The reporter starts
only when `acme.client` names a directory; it sends to the host of that
directory. A failed report is logged and tried again at the next interval.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `heartbeat.enabled` | bool | `false` | Turns the reporter on. |
| `heartbeat.interval` | duration | `1m` | Time between two reports. Write the unit: a value under `10s` stops startup. |
| `heartbeat.cert-file` | path | none | Client certificate to use instead of the TPM-backed IDevID. Set it together with `heartbeat.key-file`; one without the other stops startup. |
| `heartbeat.key-file` | path | none | Private key of `heartbeat.cert-file`. |
| `heartbeat.ca-file` | path | none | PEM bundle that verifies the control plane. Without it the platform CA store is used, then the operating system's trust store. |

## Required keys at load

These keys are in the platform YAML's `quicbaas:` section, not `daemon:`.
`platformd` checks the keys it cannot start without when it loads the config
file, before it constructs the QuicBaaS factory. A failure is a
`config.ErrInvalidConfigKey` that names the file and the dotted key:

```
config file "/etc/trusted-platform/config.yaml": key quicbaas.spiffe-trust-domain: invalid configuration: SPIFFETrustDomain: spiffe-trust-domain is required for the embedded server: ...
```

| Key | Required when | Why |
|-----|---------------|-----|
| `quicbaas.spiffe-trust-domain` | the embedded server is selected: `quicbaas.transport` is `embedded` or unset, **or the `quicbaas:` section is absent** | qrdb first boot seeds IAM (system tenant, roles, admin certificate) under this trust domain, and the `/init` admin bundle's SPIFFE SAN is issued under it. It must be a lowercase name with no scheme, port or path. |
| `quicbaas.transport` | set | It must be `embedded`, `unix`, `grpc`, `rest` or `quic`. |

The remote transports (`unix`, `grpc`, `rest`, `quic`) run no first boot, so
they do not need a trust domain. No default applies: a config that leaves the
key out is rejected, even if a code-level `App` literal carries a placeholder.
The bootstrap seeder fills the key from `platform.internal_domain` (see
[bootstrap engineering](../bootstrap/engineering.md)).

### Cluster keys

A non-empty `quicbaas.join-addresses` makes the node a member of a go-qrdb
Raft cluster: platformd passes the keys below to go-quicbaas cluster mode.
`quicbaas.Config.Validate` checks them when `App.Init` builds the store, so a
bad cluster config stops platformd before the store opens.

| Key | Rule |
|-----|------|
| `quicbaas.join-addresses` | Every member as `id=host:port`, this node included as `node-id=raft-address`. A bare `host:port`, a repeated ID or a missing self entry is refused. |
| `quicbaas.node-id`, `quicbaas.deployment-id` | Non-zero. `deployment-id` is the same on every member; left at zero, go-quicbaas would derive a different one on each. |
| `quicbaas.raft-address` | Routable: not loopback, unspecified or empty. |
| `quicbaas.raft-tls-cert-file`, `raft-tls-key-file`, `raft-tls-ca-file` | All three set. Raft between peers is always mutual TLS; a clustered config without the files is refused, never run in plaintext. |

Raft keys are read from these files; TPM-held Raft keys are not supported. The
[cluster user guide](../cluster/user.md#configuring-a-cluster)
has the full example.

### Values platformd copies into the embedded server

Some embedded-server settings are not `quicbaas:` keys. `App.initStores`
copies them from other sections before the store starts:

| Source | Embedded server setting | Rule |
|--------|-------------------------|------|
| `tpm.device` | `seal.tpm2.device` | Copied when `tpm.simulator` is off and the device is a concrete path, not empty and not `auto`. go-quicbaas's hardware probe and its tpm2 seal strategy then open the platform's TPM. For `auto` or an empty device, the device the platform finds is copied when the TPM seals the node. When nothing is copied, the probe opens go-quicbaas's default device, `/dev/tpmrm0`. |
| `tpm.platform-pcr`, `tpm.platform-pcr-bank` | `seal.tpm2` register and bank | A node sealed to the TPM is bound to the register of the platform policy. `tpm.platform-pcr: 0` cannot be used for a seal. |
| `barrier.seal_strategy` | `seal.strategy` | The strategy the daemon settled on for this node, never `auto`. |

#### The seal of the embedded node

The embedded node is always sealed unless the strategy is `none`. A missing `barrier:`
section means the default.

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `barrier.seal_strategy` | string | `auto` | `auto`, `tpm2`, `passphrase` (alias `software`), `pkcs11` or `none`. `auto` takes `tpm2` if this machine's TPM can seal the node, else `passphrase`. `shamir` is refused by name: only a separate quicbaasd offers it. |
| `barrier.shamir_threshold`, `barrier.shamir_shares` | int | `0` | For a separate quicbaasd. A value above 0 is refused on the embedded node. |

The first start records the strategy in `quicbaas.data-dir`. Later starts keep to
it: `auto` follows the record, and another named strategy is refused. A store
without a record comes from a release that did not seal it; it is refused and has
to be made again on a new `quicbaas.data-dir`.

- Sealing to the TPM needs a non-empty `tpm.golden-pcrs`; with an empty list `auto` takes the passphrase.
- An explicit `tpm2` on a TPM that is not provisioned is refused.
- The daemon does not start when the configured TPM is missing.
- `pkcs11` is handed to the node by name and has no settings of its own.

A node sealed with a passphrase waits for the operator at every start. The
[barrier guide](../barrier/user.md) describes that and the limits of each strategy.

## Public addresses

platformd sends no request to an outside service to learn its public address
unless `public-ip-lookup` is true. The public addresses are top-level keys:

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `public-ipv4` | string | empty | The node's public IPv4 address. Wins over the lookup. A value that is not an IPv4 address stops platformd with an error naming `public-ipv4`. |
| `public-ipv6` | string | empty | The node's public IPv6 address. Wins over the lookup. A value that is not an IPv6 address stops platformd with an error naming `public-ipv6`. |
| `public-ip-lookup` | bool | `false` | Asks the outside lookup service for the families left unconfigured only. One 5 s deadline bounds both requests. Each family is asked and checked on its own: an answer of the wrong family, or one that is unparsable, unspecified, loopback or multicast, is refused. A failed or refused family stays unset and is logged as a warning naming it; the other family keeps its answer, and startup continues. |

The public address is read by:

- `dns.public-ipv4` / `dns.public-ipv6`, when they are unset;
- `sdn.overlay.vtep-address`, when it is unset and overlay IPsec is off. Only the
  IPv4 address is used.

With no public address known, the DNS service omits the records that need one.
An enabled overlay without IPsec and without a VTEP address stops `platformd`
with `OverlayVTEPSettingError`, naming `sdn.overlay.vtep-address`. The address is
never read from a cloud metadata service.

## Example Configurations

### Development (loopback, the defaults)

No `daemon:` section is needed; every transport binds `127.0.0.1` on its
canonical port. gRPC TCP and QUIC still need mTLS under embedded quicbaas (see
above):

```sh
platformd serve --enable-mtls
```

### Production (gRPC and QUIC on every interface)

```yaml
daemon:
  grpc: {bind-host: 0.0.0.0, port: 10443}
  quic: {bind-host: "::", port: 9444}
```

```sh
platformd serve --enable-mtls
```

### Minimal (Unix socket only)

```sh
platformd serve --enable-rest=false --enable-grpc=false --enable-quic=false --enable-mcp=false
```

## See Also

- [Architecture](architecture.md)
- [API](api.md)
- [User guide](user.md)
