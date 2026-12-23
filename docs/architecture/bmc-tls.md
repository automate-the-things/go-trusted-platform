# BMC TLS Certificate Management Architecture

> **Status: REFERENCE** · Last verified: 2026-12-23
> Automated BMC TLS certificate issuance and renewal; [../bmc/](../bmc/) is normative.

Each platformd instance issues, deploys and renews the TLS certificate of its
own node's baseboard management controller (BMC). The embedded go-quicbaas
scheduler runs the renewal job, and the job is bound to the node that created
it.

## Components at a glance

```
 platform config, bmc: section
        |
        v
 App.InitCertManagement          called once at boot
        |
        +--> CertTargetRegistry      holds the certificates to renew
        |
        +--> RegisterCertRenewal     registers the handler and the job
        |         |
        |         v
        |    scheduler: "0 2 * * *", NodeAffinity = this node
        |         |
        |         v
        |    for each target that is due: reissue
        |                                   |
        +--> first issue, when needed ------+
                                            v
                       generate key pair, build CSR,
                       ACME dns-01, deploy through AutoCertManager
                                            |
                                            v
                          BMC, over Redfish or Supermicro CGI
```

ACME is the only issuer. Without an ACME client, issuance fails with
`ErrBMCACMEIssuerUnavailable`.

## Why dns-01, not http-01

BMCs sit on isolated management VLANs unreachable from ACME servers.
http-01 requires the validator to reach the authorizing host on
TCP/80, which is not possible here. dns-01 places a TXT
record at `_acme-challenge.<fqdn>` that the ACME server queries
instead, which works because the platform DNS is authoritative for
the internal zone.

Enforcement:
- `pkg/bmc/config.go` `Config.Validate` rejects any
  `certificate.acme.challenge` other than `dns-01`.
- `pkg/app/bmc_cert.go` `buildBMCACMERequest` checks it again.

## DNS-01 challenge handling

`buildBMCACMERequest` in `pkg/app/bmc_cert.go` gives the ACME client two
functions, one that creates the `_acme-challenge` TXT record through the
platform DNS service (`pkg/dns`) and one that removes it. The record name uses
`authz-value`, or the certificate CN when that is empty. Without a DNS
updater, issuance fails with `ErrMissingDNSUpdater`.

The ACME client comes from the go-quicbaas SDK (`sdk/go/xkms/acme/client`). It
passes the key authorization in its HTTP-01 form, so the setup function
computes the record value itself, as RFC 8555 section 8.4 requires:
`base64url(SHA-256(keyAuth))`.

## Backend selection

`pkg/bmc/auto_cert.go` `AutoCertManager` dispatches to a backend
based on vendor probe + config:

| Backend setting | Dispatch |
|---|---|
| `""` / `auto` | Probe the vendor, then use `RecommendCertBackend`: the Supermicro CGI for Supermicro, Redfish CertificateService for the others. |
| `redfish` | Always use Redfish CertificateService. |
| `smc-cgi` | Always use the Supermicro CGI. `allow_cgi_fallback` does not apply. |

`pkg/bmc` holds the interface and the factory registry. The Supermicro
backend in `pkg/bmc/smc` registers itself in its `init` function;
`pkg/app/bmc_cert.go` imports it.

### Supermicro CGI gate

`allow_cgi_fallback` (default `false`) decides whether automatic selection may
use the Supermicro CGI. On a Supermicro BMC:

- `false`: deployment stops with `ErrAutoCertCGIGated`. Nothing is uploaded,
  and Redfish is not tried.
- `true`: the CGI is used, with Redfish as the fallback when the BMC does not
  support the CGI operation.

To use a backend without the gate, set `backend` to `redfish` or `smc-cgi`. A
backend that is set explicitly has no fallback.

## Cluster scheduling

The renewal job is created with `NodeAffinity: <nodeID>`. The scheduler engine
in go-quicbaas decides for each job whether this node runs it:

| Job `NodeAffinity` | Engine | Decision |
|---|---|---|
| set | has a node ID | run only when the two are equal; leadership is not considered |
| set | has no node ID | treated as a job without affinity |
| empty | has a `LeaderChecker` | run only on the leader |
| empty | has no `LeaderChecker` | run |

Affinity fits BMC renewal because only one node can reach the BMC. Jobs that
must run once in the cluster use leadership instead.

## Keys and credentials

Each issue generates a new key pair in memory: ECDSA P-256 by default, or the
algorithm and size that `key` names. The key is not stored in the platform.
It is uploaded to the BMC with the certificate and then discarded.

Private keys and passwords are held in `*memguard.MemoryEnclave` (locked
memory) inside the services. Configuration, CLI prompts and credential records
hold a plain string before that. PEM data in an HTTP request body is also
plain, and is scrubbed after the request. See
[protected memory](../security/protected-memory.md).

## Node ownership model

Each platformd has its own BMC config:

```yaml
bmc:
  address: bmc-node-17.internal
  port: 443
  protocol: redfish
  username: admin
  password: "<password>"
  certificate:
    subject: { cn: bmc-node-17.internal }
    sans: { dns: [bmc-node-17.internal] }
    acme:
      challenge: dns-01
      authz-type: dns
      authz-value: bmc-node-17.internal
  key:
    algorithm: ECDSA
    cn: bmc-node-17.internal
  backend: auto
  allow_cgi_fallback: false
```

`certificate` and `key` must be set together. `backend` is only valid with
them. Without them, the platform does not manage the BMC certificate.

Each node registers a target named `bmc.<deviceID>` in its own
`CertTargetRegistry`. The device ID is the certificate CN, or the BMC address
and port, or the node ID. The registry can also hold the node's web service,
NTS and daemon certificates, and the same job renews them.

The job is named `platform.cert-renewal.<nodeID>`. The scheduler store is
replicated on the platform shard, so a cluster of three nodes has three jobs,
and each runs only on its own node.

## Renewal

The job runs at 02:00 every day (`0 2 * * *`) with a 30-minute timeout and 3
retries. A certificate is reissued when it expires within 30 days. A BMC
certificate is also reissued when it does not match the configured names or
cannot be read. No configuration key changes these values. An existing job
with other values is kept, and the difference is logged.

One target that fails does not stop the others. The result of each target is
in `JobResult.Output`, a JSON array of `renewalResult`. A sweep that is
cancelled returns `ErrCertRenewalSweepIncomplete`.

After an issue the platform publishes the DANE TLSA record for the new
certificate before deployment, and updates the TOFU pin and the record after
it. A failure in these steps is logged and does not stop the deployment. The
DANE steps are skipped when DANE is disabled.

## Boot

`App.InitCertManagement(ctx, scheduler, nodeID)` in
`pkg/app/bmc_cert_init.go` runs at boot from
`pkg/daemon/commands/cert_renewal_wiring.go`. It does this in order:

1. Register the BMC target, when `bmc.certificate` is configured.
2. Register the renewal handler and the job.
3. Issue a certificate, unless the BMC already has one that chains to the
   trusted roots and matches the configured names.

A failed first issue is logged and does not stop the boot. The next run of the
job tries again.

## Integration testing

`test/integration/bmc/vbmc` is a responder that serves the Redfish and
Supermicro CGI endpoints that platformd uses. It has two flavors,
`vbmc-supermicro` and `vbmc-dell`, one for each branch of the vendor probe.

`test/integration/bmc/harness.go` (build tag `integration`) provides:

- `ConfigFor(ctx, flavor)`: a `*bmc.Config` whose `TLSProvider` pins the
  public key (SPKI) that the responder presented when it was captured
- `WithDNSCert(cfg, cn)`: adds the dns-01 certificate block
- `WaitForReady(ctx, flavor)`: waits until the responder is up
- `GetStats(ctx, flavor)`: reads the counters at `/debug/stats`

See [`../bmc/engineering.md`](../bmc/engineering.md) §11 for the test strategy.

## File map

| Path | Purpose |
|---|---|
| `pkg/bmc/config.go` | `Config` and its validation |
| `pkg/bmc/identity.go` | The `certificate` and `key` blocks |
| `pkg/bmc/cert.go`, `pkg/bmc/redfish_cert.go` | Certificate interface and Redfish backend |
| `pkg/bmc/smc/cgi_cert.go` | Supermicro CGI backend |
| `pkg/bmc/auto_cert.go` | `AutoCertManager` |
| `pkg/bmc/user.go`, `pkg/bmc/ipmi_user.go`, `pkg/bmc/redfish_user.go` | BMC user management |
| `pkg/bmc/credentials.go` | `CredentialStore` interface and `MemoryStore` |
| `pkg/bmc/credentials/quicbaas_store.go` | QuicBaaS credential store |
| `pkg/bmc/rotation.go` | Password rotation |
| `pkg/app/bmc_cert.go` | Issuance and the dns-01 functions |
| `pkg/app/cert_targets.go` | `CertTargetRegistry` |
| `pkg/app/cert_renewal_handler.go` | Renewal handler and job registration |
| `pkg/app/bmc_cert_init.go` | `App.InitCertManagement` |
| `pkg/daemon/commands/cert_renewal_wiring.go` | The call at boot |
| `pkg/memguard/memory_enclave.go` | `MemoryEnclave` |
| `test/integration/bmc/vbmc/`, `test/integration/bmc/harness.go` | Integration test responder and helpers |
