# JavaScript SDK Guide

> **Status: REFERENCE** · Last verified: 2026-12-27
> Using the `trusted-platform-sdk` JavaScript/TypeScript SDK in `sdk/javascript`.

The JavaScript SDK provides a TypeScript-first client for the Trusted Platform, designed for browser and Node.js environments with built-in React integration.

## Installation

The package is not on the npm registry. Each GitHub release `v<version>`
carries it as the file `go-trusted-platform-sdk-<version>.tgz`, with a
`.sha256` file beside it. Install that file, with the version in place of
`<version>`:

```bash
npm install https://github.com/automate-the-things/go-trusted-platform/releases/download/v<version>/go-trusted-platform-sdk-<version>.tgz
```

Or with yarn:

```bash
yarn add https://github.com/automate-the-things/go-trusted-platform/releases/download/v<version>/go-trusted-platform-sdk-<version>.tgz
```

The package needs Node.js 18 or later. The hooks in
`trusted-platform-sdk/react` need React 18 or later.

## Quick Start

`baseUrl` ends in `/api`: the client adds paths that start with `/v1`, and the
platform's web service serves them under `/api/v1`.

```typescript
import { PlatformClient } from 'trusted-platform-sdk';

// Create client instance
const client = new PlatformClient({
  baseUrl: 'https://platform.example.com/api',
});

// Get platform health
const health = await client.platform.getHealth({ includeServices: true });
if (health.data) {
  console.log('Platform healthy:', health.data.health.healthy);
}

// Issue a certificate
const cert = await client.ca.issueCertificate({
  subject: { commonName: 'server.example.com' },
  validDays: 365,
});
if (cert.data) {
  console.log('Certificate serial:', cert.data.certificate?.serial);
}
```

## React Integration

### Provider Setup

Wrap your application with `PlatformProvider`:

```tsx
import { PlatformProvider } from 'trusted-platform-sdk/react';

function App() {
  return (
    <PlatformProvider
      config={{
        baseUrl: 'https://platform.example.com/api',
        credentials: 'include',
      }}
    >
      <YourApplication />
    </PlatformProvider>
  );
}
```

### Using Hooks

#### usePlatformClient

Access the client instance directly:

```tsx
import { usePlatformClient } from 'trusted-platform-sdk/react';

function Dashboard() {
  const client = usePlatformClient();

  const handleClick = async () => {
    const result = await client.platform.getVersion();
    console.log(result.data);
  };

  return <button onClick={handleClick}>Get Version</button>;
}
```

#### useApi Hook

Declarative data fetching with automatic state management:

```tsx
import { useApi, usePlatformClient } from 'trusted-platform-sdk/react';

function CertificateList() {
  const client = usePlatformClient();

  const { data, isLoading, error, refetch } = useApi(
    () => client.ca.listCertificates({ page: 1, limit: 50 }),
    [], // Dependencies array
    {
      refetchInterval: 30000, // Poll every 30s
      onSuccess: (data) => console.log('Fetched certificates'),
      onError: (error) => console.error('Fetch failed:', error),
    }
  );

  if (isLoading) return <div>Loading...</div>;
  if (error) return <div>Error: {error.message}</div>;

  return (
    <ul>
      {data?.certificates.map((cert) => (
        <li key={cert.serial}>
          {cert.commonName} - Expires: {cert.notAfter}
        </li>
      ))}
    </ul>
  );
}
```

#### useMutation Hook

Handle POST/PUT/DELETE operations with loading states:

```tsx
import { useState, type FormEvent } from 'react';
import type { CertificateRequest } from 'trusted-platform-sdk';
import { useMutation, useCA } from 'trusted-platform-sdk/react';

function IssueCertificateForm() {
  const ca = useCA();
  const [commonName, setCommonName] = useState('');

  const issueCert = useMutation(
    (request: CertificateRequest) => ca.issueCertificate(request),
    {
      onSuccess: (cert, variables) => {
        console.log(`Certificate ${cert.certificate?.serial} issued`);
        setCommonName('');
      },
      onError: (error) => {
        console.error(`Failed: ${error.message}`);
      },
    }
  );

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    issueCert.mutate({
      subject: { commonName },
      validDays: 365,
    });
  };

  return (
    <form onSubmit={handleSubmit}>
      <input
        value={commonName}
        onChange={(e) => setCommonName(e.target.value)}
        placeholder="Common Name"
      />
      <button type="submit" disabled={issueCert.isLoading}>
        {issueCert.isLoading ? 'Issuing...' : 'Issue Certificate'}
      </button>
    </form>
  );
}
```

### Service-Specific Hooks

Convenience hooks for each service:

```tsx
import {
  useAttestation,
  useCA,
  useCompute,
  useDevice,
  useDeviceTemplates,
  useDNS,
  useEAB,
  useEABList,
  useGateway,
  useIAM,
  useIDevID,
  useInvitation,
  useInvitationList,
  useKMS,
  useOverlay,
  usePlatform,
  useProvisioningSessions,
  usePXE,
  useSDN,
  useTenant,
  useTPM,
  useVPN,
  useVTPM,
} from 'trusted-platform-sdk/react';

function TPMOperations() {
  const tpm = useTPM();

  const handleSeal = async (data: string) => {
    const result = await tpm.seal({
      data: btoa(data),
      cn: 'sealed-secret',
      pcrIndices: [0, 1, 7],
    });
    return result.data;
  };

  // ... render
}
```

## Data Platform Services

The client also has service clients for the data platform: data, AI/ML,
security, infrastructure and identity. They call routes under
`/v1/quicbaas/`.

**The platform's web service does not store data on these routes.** It has
placeholder routes for storage buckets and objects, KV, time series metrics,
vector collections and namespaces, and backups. A read there answers an empty
list, a write echoes the request and stores nothing, and a delete answers
`deleted: true`. The other data platform routes do not exist on that server and
answer an error. Point `baseUrl` at a server that implements the routes before
you use the examples below.

### Service Categories

| Category | Services | Count |
|----------|----------|-------|
| Data | kv, transaction, query, quicBaaSTimeSeries, quicBaaSBackup | 5 |
| AI/ML | vector, embedding, ollama | 3 |
| Security | auth, dataKms, secrets, crypto, dynamicSecrets, certificate, seal, rbac, clusterDek | 9 |
| Infrastructure | cluster, health, operations, cache, parameterStore, scheduler, quicBaaSObjectStorage, quicBaaSObjectStorageAdmin, objectTransfer | 9 |
| Identity | dataIam (with sub-clients) | 1 |

### KV Operations

```typescript
// Put a value
await client.kv.put({
  key: 'users/user-123',
  value: JSON.stringify({ name: 'John', email: 'john@example.com' }),
});

// Get a value
const result = await client.kv.get({ key: 'users/user-123' });
if (result.data?.kv) {
  const user = JSON.parse(result.data.kv.value);
  console.log('User:', user.name);
}

// List keys with prefix
const keys = await client.kv.list({ prefix: 'users/', limit: 100 });

// Delete a key
await client.kv.delete({ key: 'users/user-123' });
```

### Vector Search

```typescript
// Insert vectors
await client.vector.insert({
  namespace: 'documents',
  vectors: [
    { id: 'doc-1', values: embedding1, metadata: { title: 'Document 1' } },
    { id: 'doc-2', values: embedding2, metadata: { title: 'Document 2' } },
  ],
});

// Search by a query vector
const results = await client.vector.search({
  namespace: 'documents',
  vector: queryEmbedding,
  topK: 10,
  filter: { category: 'technical' },
});

if (results.data) {
  results.data.results.forEach((match) => {
    console.log(`Match: ${match.id} (score: ${match.score})`);
  });
}
```

### Embedding Generation

```typescript
// Generate embedding
const embeddingResult = await client.embedding.generate({
  input: 'Hello, world!',
  provider: 'VOYAGE',
  model: 'voyage-3',
});

// Batch embedding
const batchResult = await client.embedding.generateBatch({
  inputs: ['text 1', 'text 2', 'text 3'],
  provider: 'VOYAGE',
});
```

### Secrets Management

```typescript
// Store a secret
await client.secrets.create({
  path: 'apps/myapp/database',
  data: {
    password: 'secret123',
    host: 'db.example.com',
    port: '5432',
  },
});

// Get a secret
const secret = await client.secrets.get({ path: 'apps/myapp/database' });
if (secret.data) {
  console.log('DB Host:', secret.data.data?.host);
}

// List secrets
const secretsList = await client.secrets.list({ pathPrefix: 'apps/myapp/' });
```

### Data Key Management

```typescript
// Generate a key
const key = await client.dataKms.generateKey({
  name: 'my-encryption-key',
  algorithm: 'AES_256',
});
const keyId = key.data!.key!.keyId;

// Encrypt data
const encrypted = await client.dataKms.encrypt({
  keyId,
  plaintext: btoa('sensitive data'),
});

// Decrypt data
const decrypted = await client.dataKms.decrypt({
  keyId,
  ciphertext: encrypted.data!.ciphertext!,
});
```

### Cache Operations

```typescript
// Put cache entry
await client.cache.put({
  key: 'session:user-123',
  value: JSON.stringify({ userId: 'user-123', roles: ['admin'] }),
  ttlSeconds: 3600,
});

// Get cache entry
const cached = await client.cache.get({ key: 'session:user-123' });

// Get cache stats
const stats = await client.cache.getStats();
console.log('Cache hit ratio:', stats.data?.hitRatio);
```

### Health Checks

```typescript
// Ping
const ping = await client.health.ping();

// Liveness check
const liveness = await client.health.liveness();

// Readiness check
const readiness = await client.health.readiness();
```

### Scheduled Jobs

```typescript
// Create a scheduled job
const job = await client.scheduler.createJob({
  name: 'daily-backup',
  type: 'backup',
  schedule: { type: 'cron', cronExpression: '0 2 * * *' },
  payload: { target: 'all' },
});

// List jobs
const jobs = await client.scheduler.listJobs();

// Delete a job
await client.scheduler.deleteJob({ jobId: job.data!.job.id });
```

### Data IAM

```typescript
// Create a user
const user = await client.dataIam.createUser({
  username: 'jdoe',
  email: 'user@example.com',
  displayName: 'John Doe',
});

// Create a group and add the user to it
const group = await client.dataIam.createGroup({ name: 'operators' });
await client.dataIam.addUserToGroup({
  groupId: group.data!.group.id,
  userId: user.data!.user.id,
});

// Create a policy and attach it to the group
const policy = await client.dataIam.createPolicy({
  name: 'secrets-access',
  document: JSON.stringify({
    effect: 'allow',
    actions: ['read', 'write'],
    resources: ['secrets/*'],
  }),
});
await client.dataIam.attachPolicy({
  policyId: policy.data!.policy.id,
  targetType: 'group',
  targetId: group.data!.group.id,
});
```

## React Hooks for Platform Services

The SDK provides React hooks for commonly used platform services:

```tsx
import {
  useQuicBaaSKV,
  useQuicBaaSVector,
  useQuicBaaSEmbedding,
  useQuicBaaSSecrets,
  useQuicBaaSCache,
  useQuicBaaSHealth,
  useApi,
  useMutation,
} from 'trusted-platform-sdk/react';
import type { CreateSecretRequest } from 'trusted-platform-sdk';

function DataManager() {
  const kv = useQuicBaaSKV();
  const vector = useQuicBaaSVector();
  const embeddingSvc = useQuicBaaSEmbedding();
  const secrets = useQuicBaaSSecrets();
  const cache = useQuicBaaSCache();
  const healthSvc = useQuicBaaSHealth();

  // Use with useApi for data fetching
  const { data: healthStatus } = useApi(
    () => healthSvc.ping(),
    [],
    { refetchInterval: 30000 }
  );

  // Use with useMutation for write operations
  const storeSecret = useMutation(
    (req: CreateSecretRequest) => secrets.create(req),
    { onSuccess: () => console.log('Secret stored') }
  );

  return (
    <div>
      <p>Ping: {healthStatus?.message}</p>
      <button onClick={() => storeSecret.mutate({
        path: 'app/config',
        data: { key: 'value' }
      })}>
        Store Secret
      </button>
    </div>
  );
}
```

`useQuicBaaSTimeSeries`, `useQuicBaaSObjectStorage` and
`useQuicBaaSObjectStorageAdmin` return the service clients
`quicBaaSTimeSeries`, `quicBaaSObjectStorage` and
`quicBaaSObjectStorageAdmin` in the same way.

### Vector Search with Embedding Generation

```tsx
import { useState } from 'react';
import type { VectorSearchResult } from 'trusted-platform-sdk';
import { useQuicBaaSVector, useQuicBaaSEmbedding, useMutation } from 'trusted-platform-sdk/react';

function SemanticSearch() {
  const vector = useQuicBaaSVector();
  const embeddingSvc = useQuicBaaSEmbedding();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<VectorSearchResult[]>([]);

  const search = useMutation(
    async (searchQuery: string) => {
      // Generate embedding for query
      const embResult = await embeddingSvc.generate({
        input: searchQuery,
        provider: 'VOYAGE',
      });

      // Search by the query's embedding
      return vector.search({
        namespace: 'documents',
        vector: embResult.data!.embedding.values,
        topK: 10,
      });
    },
    {
      onSuccess: (data) => setResults(data.results),
    }
  );

  return (
    <div>
      <input value={query} onChange={(e) => setQuery(e.target.value)} />
      <button onClick={() => search.mutate(query)} disabled={search.isLoading}>
        {search.isLoading ? 'Searching...' : 'Search'}
      </button>
      <ul>
        {results.map((match) => (
          <li key={match.id}>{match.id} (score: {match.score.toFixed(4)})</li>
        ))}
      </ul>
    </div>
  );
}
```

## Service Client Usage

`PlatformClient` has one property per service
(`sdk/javascript/src/client/platform-client.ts`):

| Group | Properties |
|---|---|
| Platform | `platform`, `capabilities`, `attestation`, `ca`, `tpm`, `vtpm`, `idevid`, `kms`, `eab`, `invitation`, `iam`, `tenant` |
| Infrastructure | `compute`, `device`, `bmc`, `pxe`, `dns`, `ntp`, `sdn`, `switches`, `gateway`, `overlay`, `vpn`, `proxy` |
| Data | `kv`, `transaction`, `query`, `cache`, `scheduler`, `parameterStore`, `quicBaaSTimeSeries`, `quicBaaSBackup`, `quicBaaSObjectStorage`, `quicBaaSObjectStorageAdmin`, `objectTransfer`, `vector`, `embedding`, `ollama` |
| Data security | `auth`, `dataKms`, `dataIam`, `secrets`, `dynamicSecrets`, `crypto`, `certificate`, `seal`, `rbac`, `clusterDek` |
| Data cluster | `cluster`, `health`, `operations` |

### Platform Service

```typescript
// Get platform version
const version = await client.platform.getVersion();

// Check health with service details
const health = await client.platform.getHealth({ includeServices: true });

// Get system information
const system = await client.platform.getSystemInfo();
```

### Certificate Authority

```typescript
// List certificates
const certs = await client.ca.listCertificates({
  page: 1,
  limit: 50,
});

// Issue certificate
const cert = await client.ca.issueCertificate({
  subject: {
    commonName: 'server.example.com',
    organization: 'Example Corp',
  },
  sans: { dnsNames: ['server.example.com', 'localhost'] },
  validDays: 365,
});
const serial = cert.data!.certificate!.serial;

// Sign a certificate signing request (PEM)
const signed = await client.ca.signCSR({ csrPem, validDays: 90 });

// Get certificate by serial
const retrieved = await client.ca.getCertificate(serial);

// Revoke certificate
await client.ca.revokeCertificate({
  serial,
  reason: 'KEY_COMPROMISE',
});

// Download certificate bundle
const bundle = await client.ca.getBundle();
```

Three calls administer the CA of the server. Each needs a scope of the platform
token, and without it the server's 403 is returned as it is:

| Call | Scope | What it does |
|---|---|---|
| `initCA()` | `ca:create` | Initializes the CA |
| `installCACertificates(request?)` | `trust:write` | Writes the CA's certificates to the trust store directory of the server's host |
| `uninstallCACertificates(request?)` | `trust:write` | Removes them from that directory |

```typescript
// Initialize the CA
const init = await client.ca.initCA();
console.log(init.data?.status.message, init.data?.caInfo.commonName);

// Install the root and the intermediate certificate
const installed = await client.ca.installCACertificates({ includeIntermediates: true });
console.log(installed.data?.certificatesInstalled, installed.data?.installPath);

// Remove both again
const removed = await client.ca.uninstallCACertificates({ includeIntermediates: true });
console.log(removed.data?.certificatesRemoved);
```

Without `includeIntermediates` the two trust store calls handle the root
certificate only. Run `update-ca-certificates` on the server's host after either
call to refresh its trust store. Repeating a call succeeds and changes nothing;
`status.message` says so. `initCA` is never retried: when its answer is lost,
read the state with `getInfo()`.

### TPM Operations

```typescript
// Get TPM info (GET /api/v1/tpm/info; client.platform.getTPMInfo() is the same
// call). Success means a TPM is available; the payload is the flat
// TPMInfoResponse, e.g. info.data.version === 'TPM_VERSION_2_0'.
const info = await client.tpm.getInfo();

// Seal data to PCRs
const sealed = await client.tpm.seal({
  data: btoa('secret-data'),
  cn: 'my-secret',
  pcrIndices: [0, 1, 7],
});

// Unseal data: the sealed object is addressed by its common name
const unsealed = await client.tpm.unseal({
  cn: 'my-secret',
  pcrIndices: [0, 1, 7],
});

// Get attestation quote, signed by the attestation key at akHandle
const quote = await client.tpm.quote({
  akHandle,
  pcrIndices: [0, 1, 2, 3, 4, 5, 6, 7],
  nonce: btoa(crypto.randomUUID()),
});
```

### Virtual TPM Management

```typescript
// Create vTPM bundle
const bundle = await client.vtpm.createBundle({
  options: {
    hostname: 'vm-001',
    ekAlgorithm: 'RSA',
  },
});

// List vTPM bundles
const bundles = await client.vtpm.listBundles();

// Get and validate a bundle
const fetched = await client.vtpm.getBundle(bundleId);
const validation = await client.vtpm.validateBundle(bundleId);

// Delete a bundle
await client.vtpm.deleteBundle(bundleId);
```

### IAM Service

```typescript
// Create user
await client.iam.createUser({
  tenantId: 'default',
  email: 'user@example.com',
  name: 'New User',
  roles: ['operator'],
});

// List users
const users = await client.iam.listUsers({
  tenantId: 'default',
  page: 1,
  pageSize: 50,
});

// Create role
await client.iam.createRole({
  tenantId: 'default',
  name: 'custom-role',
  permissions: ['certificates:read', 'devices:read'],
});
```

The web service answers `createUser` and `createRole` with the user or the role
itself, not inside a `user` or `role` field as the TypeScript types say. Its
JSON names are snake_case (`tenant_id`). It has no route for
`client.iam.authenticate` or `client.iam.assignRole`.

### KMS Service

```typescript
// Create encryption key
const key = await client.kms.generateKey({
  name: 'my-encryption-key',
  keySpec: { algorithm: 'AES_256', usage: ['ENCRYPT', 'DECRYPT'] },
});

// Generate random bytes
const random = await client.kms.generateRandom({ numBytes: 32 });
```

`client.kms.encrypt`, `decrypt`, `sign` and `verify` send the key name in the
body. The web service takes it in the path
(`POST /api/v1/kms/encrypt/{name}`), so these calls fail against it.

`client.kms.rewrap` moves a ciphertext to the newest version of its key
(`POST /api/v1/kms/rewrap`). The plaintext is not returned:

```typescript
const moved = await client.kms.rewrap('my-encryption-key', { ciphertext });
if (moved.data) {
  console.log(moved.data.sourceKeyVersion, '->', moved.data.destKeyVersion);
}
```

Pass `context` too when the ciphertext was made with one.

### SDN Network Zones

`client.sdn` manages the underlay network zones of the reference network
(see [SDN API §5](../sdn/api.md#5-network-zones)). The request and response
types come from `sdk/javascript/src/types/sdn-zones.ts`; their fields are the
handler's snake_case JSON names.

| Method | Route | Request | Response |
|---|---|---|---|
| `listNetworkZones(request?)` | `GET /api/v1/sdn/zones` (`?lifecycle_role=`) | `ListNetworkZonesRequest` (`lifecycleRole`) | `ListNetworkZonesResponse` (`zones`, `count`, `timestamp`) |
| `createNetworkZone(zone)` | `POST /api/v1/sdn/zones` | `CreateNetworkZoneRequest` (`NetworkZoneSpec` with a required `name`) | `NetworkZone` |
| `updateNetworkZone(name, zone)` | `PUT /api/v1/sdn/zones/{name}` | `UpdateNetworkZoneRequest` (`NetworkZoneSpec`; the path names the zone) | `NetworkZone` |
| `deleteNetworkZone(name)` | `DELETE /api/v1/sdn/zones/{name}` | zone name | `NetworkZoneDeleteResponse` (`deleted`, `restart_required`) |

`NetworkZoneSpec` carries `offset`, `port_classes`, `internet_ingress`,
`isolate_from`, `allow_to` (`NetworkZonePathSpec`: `zone`, `services`),
`services`, `isolate`, `oob`, `lifecycle_role` and `privileged_access`
(`NetworkZonePrivilegedAccess`: `reason`, `approved_by`). A `NetworkZone`
adds `name`, `numbering` (`NetworkZoneNumbering`: `vlan`, `subnet4`,
`subnet6`, `gateway`, present when the node has an `sdn.environment`),
`restart_required`, `created_at` and `updated_at`. Every accepted mutation
returns `restart_required: true`: the network plan is derived at daemon
startup.

```typescript
// List zones, optionally by lifecycle role
const zones = await client.sdn.listNetworkZones({ lifecycleRole: 'provisioning' });

// Create an owner-defined zone (offset 9-99)
const lab = await client.sdn.createNetworkZone({
  name: 'lab',
  offset: 12,
  port_classes: ['hypervisor'],
  isolate: true,
});

// Tune or replace a zone
await client.sdn.updateNetworkZone('lab', { offset: 12, port_classes: ['hypervisor'], isolate: false });

// Delete a zone (deleting an optional built-in omits it)
const removed = await client.sdn.deleteNetworkZone('lab');
```

### Gateway Address Pools, Load Balancer and Counters

`client.gateway` has these methods for the routes under
`/api/v1/sdn/gateway`:

| Method | Route |
|---|---|
| `createIPAMPool(pool)` | `POST /ipam/pools` |
| `getIPAMPool(id)` | `GET /ipam/pools/{id}` |
| `updateIPAMPool(id, pool)` | `PUT /ipam/pools/{id}` |
| `deleteIPAMPool(id)` | `DELETE /ipam/pools/{id}` |
| `addVIP(vip)` | `POST /lb/vips` |
| `listVIPs()` | `GET /lb/vips` |
| `getVIP(protocol, address, port)` | `GET /lb/vips/{protocol}/{address}/{port}` |
| `removeVIP(protocol, address, port)` | `DELETE /lb/vips/{protocol}/{address}/{port}` |
| `setVIPBackends(protocol, address, port, backends)` | `PUT /lb/vips/{protocol}/{address}/{port}/backends` |
| `getLBStatus()` | `GET /lb/status` |
| `getPerfDatapath(bridge?)` | `GET /perf/datapath` (`?bridge=`) |
| `getPerfConntrack(zone?)` | `GET /perf/conntrack` (`?zone=`) |

```typescript
const vip = await client.gateway.addVIP({
  address: '192.0.2.10',
  port: 443,
  protocol: 'tcp',
  backends: [{ address: '198.51.100.11', port: 8443 }],
});
```

The counters are JSON numbers: a value above 2^53 loses precision.

## Authentication

### Token-Based with Interceptors

```typescript
import {
  PlatformClient,
  createAuthInterceptor,
} from 'trusted-platform-sdk';

const client = new PlatformClient({
  baseUrl: 'https://platform.example.com/api',
});

// Add auth interceptor
let authToken = '';

client.addRequestInterceptor(
  createAuthInterceptor(() => authToken)
);

// Log in and store the token. The route authenticates the TLS client
// certificate of the connection; it takes no user name or password.
const login = await fetch('https://platform.example.com/api/v1/login', {
  method: 'POST',
});
authToken = (await login.json()).payload.bearer;

// Subsequent requests include the token automatically
```

The login answer holds `bearer` and `expiresAt`.

### Custom Token Refresh

`createAuthInterceptor` also takes an async function. `GET
/api/v1/login/refresh` exchanges a token that is still valid for a new one.
Call it with `fetch`, not with the same client: that client runs the
interceptor on every request, so the refresh would call itself.

```typescript
import { createAuthInterceptor } from 'trusted-platform-sdk';

// Set both from the login answer
let token = '';
let expiresAt = 0; // milliseconds

async function getToken(): Promise<string> {
  // Refresh in the last minute before the token expires
  if (Date.now() >= expiresAt - 60000) {
    const response = await fetch('https://platform.example.com/api/v1/login/refresh', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!response.ok) {
      throw new Error('log in again');
    }
    token = (await response.json()).payload;
    // The token is a JWT; its exp claim is in seconds
    const claims = token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    expiresAt = JSON.parse(atob(claims)).exp * 1000;
  }
  return token;
}

client.addRequestInterceptor(createAuthInterceptor(getToken));
```

### Cookie-Based Authentication

```typescript
const client = new PlatformClient({
  baseUrl: 'https://platform.example.com/api',
  credentials: 'include', // Send cookies with requests
});
```

## Request/Response Interceptors

### Logging Interceptor

```typescript
import {
  createLoggingRequestInterceptor,
  createLoggingResponseInterceptor,
} from 'trusted-platform-sdk';

client.addRequestInterceptor(
  createLoggingRequestInterceptor(console.log)
);

client.addResponseInterceptor(
  createLoggingResponseInterceptor(console.log)
);
```

### Request ID Interceptor

```typescript
import { createRequestIdInterceptor } from 'trusted-platform-sdk';

client.addRequestInterceptor(createRequestIdInterceptor());
```

It sets the `X-Request-ID` header to a new random UUID.

### Retry-After Interceptor

```typescript
import { createRetryAfterInterceptor } from 'trusted-platform-sdk';

client.addResponseInterceptor(createRetryAfterInterceptor());
```

When an error answer has a `Retry-After` header, its value is in
`response.error.details.context.retryAfterSeconds`: a number of seconds, 0
included, or the text of the header when it is a date.

### Custom Interceptor

```typescript
// Request interceptor
const handle = client.addRequestInterceptor((config, context) => {
  console.log(`Request: ${context.method} ${context.url}`);
  return {
    ...config,
    headers: {
      ...config.headers,
      'X-Custom-Header': 'value',
    },
  };
});

// Remove interceptor later
handle.remove();

// Response interceptor
client.addResponseInterceptor((response, context) => {
  console.log(`Response: ${context.request.method} completed in ${context.durationMs}ms`);
  return response;
});

// Error interceptor
client.addErrorInterceptor((error, context) => {
  console.error(`Request failed: ${context.url}`, error);
  return error;
});
```

## Configuration Options

```typescript
interface ApiClientConfig {
  // Base URL for API requests. Default: the first of VITE_API_URL,
  // NEXT_PUBLIC_API_URL and API_URL that is set, else '/api'
  baseUrl?: string;

  // Default headers
  headers?: Record<string, string>;

  // Credentials mode: 'omit' | 'same-origin' | 'include'
  credentials?: CredentialsMode; // Default: 'include'

  // Timeout configuration
  timeout?: {
    requestTimeoutMs?: number; // Default: 30000
    connectionTimeoutMs?: number; // Accepted, has no effect
  };

  // Retry configuration
  retry?: {
    maxRetries?: number; // Default: 3
    initialDelayMs?: number; // Default: 1000
    maxDelayMs?: number; // Default: 30000
    backoffMultiplier?: number; // Default: 2
    retryableStatuses?: number[]; // Default: [408, 429, 500, 502, 503, 504]
    retryOnNetworkError?: boolean; // Default: true
  };

  // Throw on error (vs. returning error in response)
  throwOnError?: boolean; // Default: false

  // Custom fetch implementation (for SSR or testing)
  fetch?: typeof fetch;
}
```

A response with a retryable status is retried only for `GET` and `HEAD`
requests. A network error is retried for every method.

`PlatformClient` takes one more option, `transport`: an object that implements
the exported `Transport` interface (`get`, `post`, `put`, `patch`, `delete`).
All services then send their calls through it instead of `fetch`. The
interceptors, retries and timeouts above belong to the `fetch` client and do
not act on calls through your own transport.

## TypeScript Types

The SDK exports comprehensive TypeScript types:

```typescript
import type {
  // API Response types
  ApiResponse,

  // Certificate types
  Certificate,
  CertificateRequest,

  // TPM types
  TPMInfoResponse,
  SealRequest,
  SealResponse,
  QuoteRequest,
  QuoteResponse,

  // vTPM types
  VTPMInstance,
  CreateVTPMInstanceRequest,

  // IAM types
  IAMUser,
  IAMRole,
  AuthenticateIAMResponse,

  // KMS types
  KMSKeyMetadata,
  EncryptRequest,
  EncryptResponse,

  // ... and more
} from 'trusted-platform-sdk';
```

## Error Handling

```typescript
const response = await client.ca.issueCertificate(request);

if (response.error) {
  // For a JSON error answer of the web service the code is HTTP_<status>. An
  // error answer that is not JSON has a code such as INVALID_REQUEST,
  // UNAUTHORIZED, FORBIDDEN, NOT_FOUND or SERVER_ERROR. A request that got no
  // answer has the code NETWORK_ERROR or TIMEOUT. The HTTP status, when there
  // is one, is in response.error.status.
  switch (response.error.code) {
    case 'HTTP_400':
      console.error('Invalid request:', response.error.message);
      break;
    case 'HTTP_403':
      console.error('Access denied');
      break;
    case 'HTTP_404':
      console.error('Resource not found');
      break;
    case 'HTTP_409':
      console.error('Resource already exists');
      break;
    default:
      console.error('Error:', response.error.message);
  }
  return;
}

// Success
console.log('Certificate:', response.data);
```

### Using utility functions

```typescript
import {
  isSuccessResponse,
  isErrorResponse,
  unwrapResponse,
} from 'trusted-platform-sdk';

const response = await client.ca.getCertificate(serial);

if (isSuccessResponse(response)) {
  console.log('Certificate:', response.data);
}

if (isErrorResponse(response)) {
  console.error('Error:', response.error);
}

// Unwrap or throw
try {
  const cert = unwrapResponse(response);
  console.log('Certificate:', cert);
} catch (error) {
  console.error('Failed:', error);
}
```

## Complete React Example

```tsx
import React, { useState } from 'react';
import {
  PlatformProvider,
  useApi,
  useMutation,
  useCA,
} from 'trusted-platform-sdk/react';

// Provider setup
function App() {
  return (
    <PlatformProvider
      config={{
        baseUrl: 'https://platform.example.com/api',
        credentials: 'include',
        retry: { maxRetries: 3 },
      }}
    >
      <CertificateManager />
    </PlatformProvider>
  );
}

// Certificate management component
function CertificateManager() {
  const ca = useCA();
  const [commonName, setCommonName] = useState('');

  // Fetch certificates
  const { data, isLoading, error, refetch } = useApi(
    () => ca.listCertificates({ page: 1, limit: 20 }),
    [],
    { refetchInterval: 30000 }
  );

  // Issue certificate mutation
  const issueCert = useMutation(
    (req: { commonName: string }) =>
      ca.issueCertificate({
        subject: { commonName: req.commonName },
        validDays: 365,
      }),
    {
      onSuccess: () => {
        setCommonName('');
        refetch();
      },
    }
  );

  // Revoke certificate mutation
  const revokeCert = useMutation(
    (serial: string) =>
      ca.revokeCertificate({ serial, reason: 'UNSPECIFIED' }),
    {
      onSuccess: () => refetch(),
    }
  );

  if (isLoading) return <div>Loading certificates...</div>;
  if (error) return <div>Error: {error.message}</div>;

  return (
    <div>
      <h1>Certificate Manager</h1>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          issueCert.mutate({ commonName });
        }}
      >
        <input
          value={commonName}
          onChange={(e) => setCommonName(e.target.value)}
          placeholder="Common Name"
        />
        <button type="submit" disabled={issueCert.isLoading}>
          {issueCert.isLoading ? 'Issuing...' : 'Issue Certificate'}
        </button>
      </form>

      <table>
        <thead>
          <tr>
            <th>Serial</th>
            <th>Subject</th>
            <th>Expires</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {data?.certificates.map((cert) => (
            <tr key={cert.serial}>
              <td>{cert.serial}</td>
              <td>{cert.commonName}</td>
              <td>{new Date(cert.notAfter).toLocaleDateString()}</td>
              <td>
                <button
                  onClick={() => revokeCert.mutate(cert.serial)}
                  disabled={revokeCert.isLoading}
                >
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default App;
```
