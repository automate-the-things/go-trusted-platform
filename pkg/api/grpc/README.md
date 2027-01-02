# Platform Daemon gRPC API

This package contains the gRPC service definitions for the `platformd` daemon's internal API.

## Overview

The platformd daemon exposes a comprehensive gRPC API over a Unix socket for root-level operations. This is an **INTERNAL API** not intended for direct external access. Clients include:

- `platformctl` - Local CLI tool for platform operations

`platformd` is the only process that serves this API. It serves the API on the Unix socket and on a gRPC TCP listener, which listens on loopback by default. The same daemon also serves REST, QUIC and MCP; see `docs/daemon/api.md` for the transport model.

## Architecture

```
┌──────────────┐         ┌──────────────┐
│ platformctl  │────────▶│  platformd   │
└──────────────┘         │   (daemon)   │
                         │ Unix Socket  │
                         └──────────────┘
```

## Service Definitions

### 1. PlatformDaemon (`daemon.proto`)

Main orchestration service that provides:
- System status and health checks
- Liveness and readiness probes, version and shutdown
- Service status and listing (there is no call that starts, stops or restarts one service)
- Configuration read, update and reload
- Event, log, and metrics streaming
- Listing and dumping of the stored entity types

### 2. TPMService (`tpm.proto`)

Trusted Platform Module operations:
- TPM information and capabilities
- Provisioning (EK, SRK, AK creation)
- Seal/unseal operations
- Attestation (quote generation and verification)
- Reading and extending PCRs
- Credential challenges (`MakeCredential`, `ActivateCredential`)
- NVRAM operations
- Random number generation
- Event log access

### 3. SDNService (`sdn.proto`)

Software-Defined Networking operations:
- Bridge management (Open vSwitch; the bridge type in the request does not create a Linux bridge)
- Port operations (add, delete, statistics)
- OpenFlow rule management
- VLAN configuration
- Network policies and network zones
- Port authentication: `AuthenticatePort` and `RevokePortAuth` are defined but not available; both answer `FailedPrecondition`
- Flow log streaming

### 4. ComputeService (`compute.proto`)

Virtual machine and container lifecycle:
- VM creation, start, stop, delete
- Container operations (attach, exec, logs, metrics and attestation answer `Unimplemented` when the container orchestrator does not support them)
- Console attachment and streaming
- Disk operations (attach, detach, resize)
- Snapshot management
- Cold and live migration
- VM attestation (vTPM)
- Resource metrics

### 5. Common Types (`common.proto`)

Shared types and enums:
- Error codes and status
- Key algorithms and attributes
- Hash algorithms
- Resource limits
- Pagination
- Health status

## Protocol Buffer Files

```
pkg/api/grpc/
├── proto/
│   ├── common.proto      # Shared types and enums
│   ├── tpm.proto         # TPM service definitions
│   ├── sdn.proto         # SDN service definitions
│   ├── compute.proto     # Compute service definitions
│   ├── daemon.proto      # Main daemon service
│   └── ...               # One file for each further service
├── buf.gen.yaml          # Code generation settings; output goes to sdk/go/gen/
├── generate.go           # go:generate directive; calls a local protoc on some of the files
└── README.md             # This file
```

## Code Generation

### Prerequisites

Install [`buf`](https://buf.build/docs/installation). `buf.gen.yaml` uses the
remote plugins `buf.build/protocolbuffers/go` and `buf.build/grpc/go`, so the
generation needs network access and no local `protoc` plugins.

### Generate Go Code

From the repository root:

```bash
make proto
```

This runs `buf generate` for every file in `proto/` and writes:
- `sdk/go/gen/*.pb.go` - Protocol buffer message types
- `sdk/go/gen/*_grpc.pb.go` - gRPC service interfaces

`make proto-lint` checks the proto files with `buf lint`.

### Clean Generated Code

```bash
make proto-clean
```

## Usage Examples

### Server Implementation

```go
package main

import (
    "context"
    "log"
    "net"

    "google.golang.org/grpc"
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type daemonServer struct {
    platformv1.UnimplementedPlatformDaemonServer
    // ... dependencies
}

func (s *daemonServer) GetStatus(ctx context.Context, req *platformv1.GetStatusRequest) (*platformv1.GetStatusResponse, error) {
    return &platformv1.GetStatusResponse{
        Status: platformv1.SystemStatus_SYSTEM_STATUS_READY,
        Info: &platformv1.PlatformInfo{
            Hostname: "platform-01",
            Version: "1.4.0",
            // ...
        },
    }, nil
}

func main() {
    lis, err := net.Listen("unix", "/run/platformd.sock")
    if err != nil {
        log.Fatalf("failed to listen: %v", err)
    }

    grpcServer := grpc.NewServer()
    platformv1.RegisterPlatformDaemonServer(grpcServer, &daemonServer{})

    if err := grpcServer.Serve(lis); err != nil {
        log.Fatalf("failed to serve: %v", err)
    }
}
```

### Client Implementation

```go
package main

import (
    "context"
    "log"

    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials/insecure"
    platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func main() {
    conn, err := grpc.NewClient(
        "unix:///run/platformd.sock",
        grpc.WithTransportCredentials(insecure.NewCredentials()),
    )
    if err != nil {
        log.Fatalf("failed to connect: %v", err)
    }
    defer conn.Close()

    client := platformv1.NewPlatformDaemonClient(conn)

    resp, err := client.GetStatus(context.Background(), &platformv1.GetStatusRequest{})
    if err != nil {
        log.Fatalf("failed to get status: %v", err)
    }

    log.Printf("Platform Status: %v", resp.Status)
}
```

### Streaming Events

The daemon does not apply the filters in `StreamEventsRequest`: a client
receives every event and filters on its own side. Today the daemon publishes
one kind of event, an `EVENT_TYPE_ERROR` event for a bridge address conflict.

```go
stream, err := client.StreamEvents(context.Background(), &platformv1.StreamEventsRequest{})
if err != nil {
    log.Fatalf("failed to stream events: %v", err)
}

for {
    event, err := stream.Recv()
    if err == io.EOF {
        break
    }
    if err != nil {
        log.Fatalf("error receiving event: %v", err)
    }
    log.Printf("Event: %v - %s", event.Type, event.Message)
}
```

## Design Principles

### 1. Internal API Design
- Unix socket transport for local IPC
- Root-level operations only
- No authentication required (socket permissions provide access control)
- High performance, low overhead

### 2. Error Handling
- Errors are returned as gRPC status codes with a message
- `ErrorDetail` in `common.proto` is filled only in the `Shutdown` response

### 3. Streaming Support
- Console output (VM/container)
- Event, log and metrics streams (`StreamEvents`, `StreamLogs`, `StreamMetrics`). They send only what is published after the client connects and do not apply the filters in the request

### 4. Resource Management
- Pagination for large result sets
- Label selectors for filtering the VM list
- Resource limits and quotas
- Proper resource cleanup

### 5. Observability
- Comprehensive metrics
- Structured logging
- Event tracking
- Health checks

## API Versioning

The API uses semantic versioning with the package version `platform.v1`. From the production release of version 1 a breaking change means a new package version (e.g., `platform.v2`), as [docs/public-surface/README.md](../../../docs/public-surface/README.md) states.

### Backward Compatibility

When making changes:
- Add new fields instead of modifying existing ones
- Mark deprecated fields with comments
- From the production release of version 1, keep a deprecated field until the next major version and through at least two minor releases, as [docs/public-surface/README.md](../../../docs/public-surface/README.md) states
- Use reserved field numbers for removed fields

Example (a made-up message, not one of the API):
```protobuf
message ExampleConfig {
  string name = 1;

  // Deprecated: use cpu.cores instead
  uint32 vcpus = 2 [deprecated = true];

  CPUConfig cpu = 3;

  reserved 4; // Previously used for memory_mb
}
```

## Testing

### Unit Tests

Test message serialization and deserialization:

```go
func TestVMConfigSerialization(t *testing.T) {
    config := &platformv1.VMConfig{
        Name: "test-vm",
        Cpu: &platformv1.CPUConfig{
            Cores: 4,
        },
    }

    data, err := proto.Marshal(config)
    if err != nil {
        t.Fatalf("failed to marshal: %v", err)
    }

    decoded := &platformv1.VMConfig{}
    if err := proto.Unmarshal(data, decoded); err != nil {
        t.Fatalf("failed to unmarshal: %v", err)
    }

    if decoded.Name != "test-vm" {
        t.Errorf("expected name 'test-vm', got '%s'", decoded.Name)
    }
}
```

### Integration Tests

Test actual gRPC communication:

```go
func TestPlatformDaemonService(t *testing.T) {
    // Start test server
    lis := bufconn.Listen(bufSize)
    s := grpc.NewServer()
    platformv1.RegisterPlatformDaemonServer(s, &testDaemonServer{})
    go s.Serve(lis)
    defer s.Stop()

    // Create client
    conn, _ := grpc.NewClient("passthrough:///bufnet",
        grpc.WithContextDialer(bufDialer(lis)),
        grpc.WithTransportCredentials(insecure.NewCredentials()))
    defer conn.Close()

    client := platformv1.NewPlatformDaemonClient(conn)

    // Test RPC
    resp, err := client.GetStatus(ctx, &platformv1.GetStatusRequest{})
    if err != nil {
        t.Fatalf("GetStatus failed: %v", err)
    }

    if resp.Status != platformv1.SystemStatus_SYSTEM_STATUS_READY {
        t.Errorf("expected READY status, got %v", resp.Status)
    }
}
```

## Security Considerations

### Unix Socket Permissions

The daemon socket should have restricted permissions:

```bash
# Socket owned by root, group platformd
chown root:platformd /var/run/platformd.sock
chmod 0660 /var/run/platformd.sock
```

### TLS (Future)

For remote access to the platformd gRPC listener:
- Mutual TLS authentication
- Certificate-based authorization
- Client certificate validation
- Encrypted transport

### Input Validation

All service implementations must:
- Validate all input parameters
- Sanitize file paths
- Check resource limits
- Verify permissions

## Performance Considerations

### Message Size Limits

Default gRPC message size: 4MB
- Large files: Use streaming RPCs
- Console output: Stream in chunks
- TPM event log: `GetEventLog` returns the log in one response

### Connection Pooling

Clients should reuse connections:
```go
var (
    conn   *grpc.ClientConn
    connMu sync.Mutex
)

func getConnection() (*grpc.ClientConn, error) {
    connMu.Lock()
    defer connMu.Unlock()

    if conn != nil {
        return conn, nil
    }

    var err error
    conn, err = grpc.NewClient("unix:///run/platformd.sock", ...)
    return conn, err
}
```

### Timeouts

Always use context timeouts:
```go
ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()

resp, err := client.GetStatus(ctx, req)
```

## Future Enhancements

1. gRPC-Web support for browser clients
2. Policy-based authorization
3. Audit logging for all operations
4. Rate limiting per client
5. Request/response compression
6. OpenTelemetry tracing integration

## References

- [gRPC Documentation](https://grpc.io/docs/)
- [Protocol Buffers v3](https://protobuf.dev/)
- [gRPC-Go](https://github.com/grpc/grpc-go)
- [go-trusted-platform Documentation](../../../docs/)

## Contributing

When adding new RPC methods:

1. Add the method to the appropriate service in the proto file
2. Define request/response messages
3. Update this README with usage examples
4. Regenerate code with `make proto`
5. Implement the server-side handler
6. Add unit and integration tests
7. Update API documentation

## License

See repository root LICENSE file.
