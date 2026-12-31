# IAM Configuration

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `quicbaas:` keys that choose and configure the IAM backend, the mTLS
> adapter options, the policy document and the gRPC request fields.

The platform wraps the go-quicbaas IAM client. It has no `iam:` section of its
own:

| What | Where it is set |
|---|---|
| IAM backend and its storage | `quicbaas:` in the platform config |
| Sessions, passkeys, CORS | `webservices:` in the platform config |
| Certificate authentication | `pkg/auth` options, set by the daemon in code |
| Tenants, users, roles, policies | At runtime, through the IAM API |

## IAM backend

```yaml
quicbaas:
  # embedded (default): an in-process go-quicbaas server.
  # unix, grpc, rest, quic: a remote go-quicbaas.
  transport: embedded

  # Storage backend of the embedded server:
  # - "memory": no persistence (testing)
  # - "file": simple file storage (development)
  # - "pebble": PebbleDB (default)
  # Any other value fails validation. Clustering is not a backend: a pebble
  # node joins peers through raft-address and join-addresses.
  storage-backend: pebble

  # Data directory
  data-dir: trusted-data/quicbaas

  # Write-ahead log directory (defaults to data-dir/wal)
  wal-dir: trusted-data/quicbaas/wal

  # Trust domain of the embedded server. Required.
  spiffe-trust-domain: example.internal

  # Node identifier, unique within a cluster
  node-id: 1

  # In-memory cache size in bytes (default: 128MB)
  cache-size: 134217728

  # Log level: debug, info, warn, error
  log-level: warn

  # Read consistency: linearizable (default), strong, eventual.
  # An unrecognized value silently falls back to linearizable.
  consistency-level: linearizable

  # Raft address advertised to peers (cluster members only)
  raft-address: "192.0.2.10:63000"

  # Every cluster member as "id=host:port", this node included. When set,
  # raft-address must be routable, and deployment-id and the three Raft TLS
  # files are required (see docs/cluster/user.md).
  deployment-id: 100
  join-addresses:
    - "1=192.0.2.10:63000"
    - "2=192.0.2.11:63000"
    - "3=192.0.2.12:63000"
  raft-tls-cert-file: /etc/trusted-platform/raft/tls.crt
  raft-tls-key-file: /etc/trusted-platform/raft/tls.key
  raft-tls-ca-file: /etc/trusted-platform/raft/ca.crt
```

A remote transport takes `address`, or `unix-socket` for `unix`. The `grpc`
transport also takes a connection pool, which needs both counts:

```yaml
quicbaas:
  transport: grpc
  address: "db.example.com:10443"
  pool:
    min-connections: 1
    max-connections: 4
```

A `pool` section on any other transport is refused at start, and so is
`max-idle-time` in it: the go-quicbaas SDK has no idle limit. The embedded
backend refuses some IAM operations that a remote go-quicbaas serves; see
[architecture.md](architecture.md#what-the-embedded-backend-refuses).

## Build tag

The IAM service needs the `iam` build tag. It is always in the Makefile's
`BUILD_TAGS` (see [Build Tags](../configuration/build-tags.md)), so a plain
build includes it:

```bash
make build
# Outside make, never type the tag list by hand:
go build -tags "$(make -s print-build-tags)" ./cmd/platformd
```

In a build without the tag, `NewIAMService` returns `ErrInvalidConfig`.

## mTLS authentication

The adapter turns a client certificate into an identity. It is configured in
code:

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/auth"

adapter, err := auth.NewMTLSAdapter(
    logger,
    certificateAuthority,
    auth.WithTrustedRoots(rootCertPool),
    auth.WithIdentityField(auth.IdentityFieldEmail),
    auth.WithRequireRevocation("https://crl.example.com"),
    auth.WithIDevIDValidation(true),
    auth.WithRequireClientAuth(true),
)
```

`NewMTLSAdapter` (`pkg/auth/mtls.go`) refuses a nil logger with `ErrNilLogger`
and a nil CA with `ErrNilCA`. With no options, the identity comes from the email
SAN and a client certificate is required (`DefaultMTLSConfig`,
`pkg/auth/interface.go`). The tenant is always the first Organizational Unit of
the certificate subject.

### Identity field

| Field | Value | Certificate source |
|-------|-------|-------------------|
| `IdentityFieldEmail` | `email` | Email SAN |
| `IdentityFieldCN` | `cn` | Common Name |
| `IdentityFieldSerialNumber` | `serial_number` | Subject Serial Number |
| `IdentityFieldSubjectDN` | `subject_dn` | Full Subject DN |
| `IdentityFieldOrganization` | `organization` | Organization |
| `IdentityFieldOrganizationalUnit` | `organizational_unit` | Organizational Unit |

### `MTLSConfig`

| Option | Type | Description |
|--------|------|-------------|
| `TrustedRoots` | `*x509.CertPool` | Trusted root CA certificates. When nil, the adapter uses the CA's bundle; when that cannot be read, authentication is refused with `ErrMissingTrustedRoots` |
| `RequireRevocation` | `bool` | Ask the CA whether the certificate is revoked. A failed lookup refuses the certificate (`ErrRevocationCheckFailed`) |
| `RevocationEndpoint` | `string` | Stored only; the check asks the CA, not this URL |
| `IdentityField` | `IdentityField` | Certificate field for the identity |
| `TenantField` | `IdentityField` | No effect |
| `DefaultTenant` | `string` | No effect |
| `ValidateIDevID` | `bool` | Check IDevID certificates |
| `RequireClientAuth` | `bool` | Require a client certificate |

## Policy document

A policy grants or denies actions on resources to the subjects it selects. The
go-quicbaas document is:

```yaml
apiVersion: iam.quicbaas.io/v1
kind: Policy
metadata:
  name: device-readers
  tenant: tenant-1
spec:
  subjects:
    roles: ["operator"]
  rules:
    - name: read-devices
      effect: allow
      actions: ["read", "list"]
      resources: ["devices/*"]
```

| Key | Meaning |
|---|---|
| `spec.subjects` | Who the policy covers: `users`, `roles`, `services`, `match`, `authenticated`, `any` (`groups` is refused, see below) |
| `spec.variables` | Reusable expressions |
| `spec.rules` | At least one rule |
| `rules[].name` | Rule name |
| `rules[].effect` | `allow` or `deny` |
| `rules[].priority` | Rule priority |
| `rules[].actions` | At least one; `*` matches every action, any other value matches exactly |
| `rules[].resources` | At least one resource pattern |
| `rules[].when`, `rules[].unless` | Conditions: `expression`, `and`, `or`, `not` |

### What the web REST API takes

`POST /api/v1/iam/policies` takes the document in `spec_yaml` and the `name`,
`description`, `priority` and `labels` as fields of their own. It reads **only
the rules** of the document, from `spec.rules` or from a top-level `rules`
(`parsePolicyRulesFromYAML`, `pkg/webservice/v1/rest/iam/adapter.go`):

- A rule takes `name`, `effect`, `priority`, `actions` and `resources`. An
  unknown key is refused.
- A rule with `when`, `unless` or `subjects` is refused.
- Set `effect` on every rule, to allow or to deny. An empty or other value is
  refused.
- A document without rules creates a policy with one rule that denies every
  action.

### Policies that name a group

IAM groups are not supported and no subject carries any, so a policy that names
a group would never apply. Creating or updating a policy is refused with "not
supported" (REST `501`, gRPC `Unimplemented`) when `spec.subjects.groups` is
set, or when a condition or a variable reads `subject.groups`. With the embedded
IAM, the daemon logs one warning at start for each stored policy that names a
group. Replace such a policy with one that selects `users` or `roles`.

### What gRPC and the CLI do

`CreatePolicy` over gRPC sends the document without structured rules, and the
SDK refuses it with "at least one rule is required" (`InvalidArgument`). Create
policies through the web REST API.

## Requests over gRPC

```go
// Create a user
user, err := iamClient.CreateUser(ctx, &platformv1.CreateIAMUserRequest{
    TenantId: "tenant-1",
    Email:    "ops@example.com",
    Name:     "Ops",
    Roles:    []string{"operator"},
})

// Check a permission. The embedded backend refuses this call.
check, err := iamClient.CheckPermission(ctx, &platformv1.CheckIAMPermissionRequest{
    TenantId:   "tenant-1",
    SubjectId:  "user-123",
    Action:     "read",
    Resource:   "devices/device-456",
    Roles:      []string{"operator"},
    Groups:     []string{"ops-team"},
    Context:    map[string]string{"source_ip": "192.0.2.5"},
    Attributes: map[string]string{"department": "engineering"},
})

// Create an IAM tenant
tenant, err := iamClient.CreateTenant(ctx, &platformv1.CreateIAMTenantRequest{
    Id:       "acme-corp",
    Name:     "ACME Corporation",
    Settings: &platformv1.IAMTenantSettings{MfaRequired: true},
})
```

`IAMTenantSettings.max_users` is forwarded to the backend when it is above zero,
and tenant replies carry the limit the backend returns. The MCP tool
`iam_create_tenant` refuses a value outside 0 to 2147483647. The embedded backend
stores no tenant settings, so `max_users` and `mfa_required` have no effect
there. Users, groups, roles, policies and applications each belong to one
tenant.

## Daemon option

`SkipIAMValidation` in `daemon.Config` (`pkg/api/daemon/config.go`) starts the
daemon without the IAM service. It is for tests only.

## Complete example

```yaml
debug: false
platform-dir: /var/lib/trusted-platform
config-dir: /etc/trusted-platform
log-dir: /var/log/trusted-platform

quicbaas:
  storage-backend: pebble
  data-dir: /var/lib/trusted-platform/quicbaas
  wal-dir: /var/lib/trusted-platform/quicbaas/wal
  spiffe-trust-domain: example.internal
  node-id: 1
  cache-size: 134217728  # 128MB
  log-level: warn
  consistency-level: linearizable

webservices:
  - name: api
    port: 8080
    tls-port: 8443

    jwt:
      expiration: 60        # minutes
      issuer: trusted-platform

    webauthn:
      display-name: Trusted Platform
      id: example.com
      origins:
        - https://example.com
        - https://api.example.com

    cors:
      allowed-origins:
        - https://example.com
        - https://api.example.com
      allowed-methods:
        - GET
        - POST
        - PUT
        - DELETE
        - OPTIONS
      allowed-headers:
        - Authorization
        - Content-Type
        - X-Request-ID
      allow-credentials: true
```

## Validation

The embedded `quicbaas:` configuration is validated at startup:

| Field | Validation |
|-------|------------|
| `quicbaas.transport` | `embedded`, `unix`, `grpc`, `rest` or `quic`; empty means `embedded` |
| `quicbaas.storage-backend` | `memory`, `file` or `pebble`; empty means `pebble` |
| `quicbaas.data-dir` | Required for `file` and `pebble` |
| `quicbaas.wal-dir` | Required for `pebble`; defaults to `data-dir/wal` |
| `quicbaas.cache-size` | Zero or negative means 128MB |
| `quicbaas.raft-address` | Must be routable when `join-addresses` is set |
| `quicbaas.deployment-id`, `quicbaas.raft-tls-*-file` | Required when `join-addresses` is set |
| `quicbaas.spiffe-trust-domain` | Required |

`node-id` and `consistency-level` are not validated.

## Troubleshooting

| Symptom | Check |
|---|---|
| IAM calls answer "IAM service not available" | The build has the `iam` tag (`make -s print-build-tags`); the `quicbaas:` section is valid; the daemon log shows that the IAM service started |
| Client certificate refused | The chain ends in a trusted root; the certificate is neither expired nor revoked; the identity field is present in the certificate |
| `UNIMPLEMENTED: embedded: unknown method` | The embedded backend does not serve the operation ([architecture.md](architecture.md#what-the-embedded-backend-refuses)) |
| The backend does not start | `data-dir` and `wal-dir` are writable; `spiffe-trust-domain` is set; in a cluster, `raft-address` and `join-addresses` are reachable and `node-id` is unique |
