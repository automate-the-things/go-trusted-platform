# pkg/api/daemon

The `platformd` API server: the `PlatformDaemon` gRPC service and the services
served over the Unix socket, gRPC, REST, QUIC and MCP. `daemon.New` takes the
configuration, the application and one option per transport; the package
comment in `doc.go` has an example.

- [Engineering contract](../../../docs/daemon/engineering.md): the RPCs,
  invariants, authorization, the services the daemon lists, and tests
- [Architecture](../../../docs/daemon/architecture.md) and
  [API](../../../docs/daemon/api.md)
- [Configuration](../../../docs/daemon/configuration.md): listen addresses and
  `platformd serve` flags
