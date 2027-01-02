# vBMC -- Virtual BMC responder for integration tests

A minimal Go service that impersonates a BMC for integration testing.
It serves the subset of BMC protocols and endpoints that platformd's
cert-management and power-control code exercises.

## What vBMC is

vBMC exposes four protocol surfaces:

- **Redfish HTTPS** on port 8443 -- self-signed ECDSA P-256 cert at
  startup; accepts new certs via `CertificateService.ReplaceCertificate`
  and serves them on subsequent TLS handshakes via atomic handle swap.
- **Supermicro ATEN CGI** on the same port 8443 -- `login.cgi`,
  `upload_ssl.cgi`, `op.cgi` (SSL_VALIDATE), `BMC_reset.cgi`,
  `logout.cgi`.
- **IPMI 2.0 RMCP+** on UDP port 6230 -- backed by the reusable
  simulator in [`pkg/bmc/rmcpsim`](../../../../pkg/bmc/rmcpsim/simulator.go).
  Handles RAKP handshake (HMAC-SHA1 / HMAC-SHA256), AES-CBC-128
  confidentiality, and canned responses for Chassis Status, Chassis
  Control, Get/Set System Boot Options, Get Device ID, Set Session
  Privilege, and Close Session. Set/Get User Access, Set/Get User Name
  and Set User Password work on an in-memory user table. Get SDR
  Repository Info reports zero records, and Get FRU Inventory Area Info
  answers with completion code `0xD5` (not supported).
- **Plain HTTP** on port 8445 -- serves only `GET /tls/ca`, the PEM of
  the certificate that vBMC made at startup.

## What vBMC is NOT

- **Not a production binary** -- never built for release, lives
  entirely under `test/integration/`.
- **Not a drop-in for real BMC hardware** -- no firmware simulation,
  no SEL, no persistent storage, no sensor data records.
- **Not a substitute for hardware validation** -- real X10/X11/iDRAC
  hardware testing is still required. For a Supermicro BMC the `auto`
  certificate backend picks CGI only when `allow_cgi_fallback` is `true`
  in the `bmc:` configuration; the default is `false`.

## Vendor flavors

Controlled via the `VBMC_VENDOR` environment variable (case does not matter):

| Value        | Redfish CertificateService | ATEN CGI endpoints | IPMI RMCP+ |
|--------------|:--------------------------:|:------------------:|:----------:|
| `Supermicro` | yes                        | yes                | yes        |
| `Dell`       | yes                        | yes                | yes        |

Any other string is accepted and set as the `Vendor` field in the
Redfish root response. The vendor changes the `Vendor` and `Oem` fields
and the hardware identity only: every route answers for every vendor.

The System and Chassis identity follows the vendor, so `pkg/quirks`
resolves a distinct quirk per variant:

| Value        | `Manufacturer` | `Model`          | `PartNumber`           | Resolves to quirk |
|--------------|----------------|------------------|------------------------|-------------------|
| `Supermicro` | `Supermicro`   | `X10SDV-TP8F`    | `SYS-5018D-FN8T-AS001` | Supermicro X10SDV |
| `Dell`       | `Dell Inc.`    | `PowerEdge R650` | `0X3D66A00`            | Dell Inc.         |
| other        | the value      | `Virtual BMC`    | `VBMC-GENERIC`         | generic defaults  |

Every resource the service root advertises is served; a unit test follows
each advertised `@odata.id` and fails on a 404.

## Endpoints

| Method | Path                                                                        | Purpose |
|--------|-----------------------------------------------------------------------------|---------|
| GET    | `/redfish/v1/`                                                              | vendor probe (sets `Vendor` + `Oem`) |
| GET    | `/redfish/v1/Systems`, `/redfish/v1/Chassis`                                | collections (one member each) |
| GET    | `/redfish/v1/Systems/1`, `/redfish/v1/Chassis/1`                            | hardware identity: `Manufacturer`, `Model`, `PartNumber`, `SerialNumber`, `SKU` |
| GET    | `/redfish/v1/Systems/1/EthernetInterfaces`, `.../1`, `.../2`                | host network interfaces with their `MACAddress`, the primary first |
| GET    | `/redfish/v1/Managers`                                                      | collection |
| GET    | `/redfish/v1/Managers/1`                                                    | manager resource + reset action |
| POST   | `/redfish/v1/Managers/1/Actions/Manager.Reset`                              | reset ack |
| POST   | `/redfish/v1/CertificateService/Actions/CertificateService.ReplaceCertificate` | install bundle |
| DELETE | `/redfish/v1/Managers/1/NetworkProtocol/HTTPS/Certificates/1`               | factory restore: installs a new certificate signed by the startup certificate |
| POST   | `/cgi/login.cgi`                                                            | open session; sets SID cookie |
| POST   | `/cgi/upload_ssl.cgi`                                                       | multipart cert+key install |
| POST   | `/cgi/op.cgi` (op=SSL_VALIDATE)                                             | post-upload validation |
| POST   | `/cgi/BMC_reset.cgi`                                                        | reset ack |
| POST   | `/cgi/logout.cgi`                                                           | close session |
| GET    | `/healthz`                                                                  | liveness |
| GET    | `/debug/stats`                                                              | test-assertion counters |
| PUT    | `/debug/health`                                                             | sets the `Status.Health` of `/redfish/v1/Systems/1` from `{"Health":"Critical"}`; empty (the default) means no `Status` |
| GET    | `/tls/ca` on `VBMC_CA_ADDR` (default `:8445`, plain HTTP)                   | PEM of the startup certificate, the trust anchor for clients |
| UDP    | `VBMC_IPMI_ADDR` (default `:6230`)                                          | IPMI 2.0 RMCP+ (RAKP handshake, Chassis + App commands) |

## Environment

| Variable             | Default                          | Purpose |
|----------------------|----------------------------------|---------|
| `VBMC_HTTPS_ADDR`    | `:8443`                          | HTTPS listen address |
| `VBMC_CA_ADDR`       | `:8445`                          | plain HTTP listen address that serves `/tls/ca` |
| `VBMC_VENDOR`        | `Supermicro`                     | `Supermicro` \| `Dell` \| any string set as `Vendor` field |
| `VBMC_CN`            | `vbmc.example.internal` | CN / DNS-SAN on the initial self-signed cert |
| `VBMC_LOG_LEVEL`     | `info`                           | `debug` \| `info` \| `warn` \| `error` |
| `VBMC_IPMI_ADDR`     | `:6230`                          | UDP listen address for RMCP+ (6230 avoids privileged port 623) |
| `VBMC_IPMI_USER`     | `ADMIN`                          | BMC account the simulator accepts |
| `VBMC_IPMI_PASSWORD` | `ADMIN`                          | BMC account password; updated at runtime via Set User Password |

## How to run

### Via the BMC suite

`make integration-test-bmc` builds and starts vBMC inside the test
container. The runner sets `VBMC_VENDOR=Dell`, serves HTTPS on TCP
`127.0.0.1:6230`, IPMI on UDP `127.0.0.1:6230` and `/tls/ca` on
`127.0.0.1:8645`, and exports `VBMC_DELL_ADDR` and `VBMC_DELL_IPMI_ADDR`
so that the tests find it.

### Via docker-compose (devcontainer)

`make devcontainer-compose-up` starts the `vbmc-supermicro` and
`vbmc-dell` services of this file:

```
build/docker/devcontainer/docker-compose.yml
```

The test harness addresses them by service hostname on the compose
network when `VBMC_<FLAVOR>_ADDR` and `VBMC_<FLAVOR>_IPMI_ADDR` are not set.

### Standalone

```bash
go run ./test/integration/bmc/vbmc/
```

Or build and run:

```bash
go build -o /tmp/vbmc ./test/integration/bmc/vbmc/
VBMC_HTTPS_ADDR=:28443 /tmp/vbmc
```

Smoke test:

```bash
curl -sk https://127.0.0.1:28443/healthz         # -> ok
curl -sk https://127.0.0.1:28443/redfish/v1/     # -> {...,"Vendor":"Supermicro"}
curl -sk https://127.0.0.1:28443/debug/stats     # -> counters
```

### Docker build

From repo root:

```bash
docker build -f test/integration/bmc/vbmc/Dockerfile -t trusted-platform-vbmc:latest .
```

## Test assertions

`GET /debug/stats` returns a counter snapshot. `GetStats` in
[`harness.go`](../harness.go) reads it, so a test can compare the counters
before and after a scenario. No test calls it today. `cert_replace` counts
Redfish and CGI installs and factory restores; `reset` counts Redfish and
CGI resets:

```json
{
  "vendor":          "Supermicro",
  "cert_replace":    3,
  "reset":           3,
  "active_sessions": 0
}
```

## Keeping vBMC in step with real hardware

Nothing compares vBMC with a real BMC automatically. When a run against
physical hardware shows a new endpoint or response shape, change the
handlers in `main.go` by hand. The
[BMC engineering page](../../../../docs/bmc/engineering.md) describes how
to capture a HAR trace for the comparison.
