# X10 Supermicro CGI Cert Upload -- Hardware Validation Procedure

> **Status: REFERENCE** · Last verified: 2026-12-23
> The hardware procedure that validates the Supermicro ATEN CGI certificate upload (`pkg/bmc/smc`) against a real X10 BMC.

## Purpose

platformd replaces the web certificate of a Supermicro X10 BMC through
the vendor's CGI endpoints (`pkg/bmc/smc/cgi_cert.go`). An operator
follows this runbook to confirm that flow against one board and firmware
version before relying on it, that is, before setting `backend: smc-cgi`
for BMCs in production.

## Why the gate exists

`pkg/bmc/smc/` implements the five-step ATEN CGI cert upload flow
(login -> upload_ssl -> SSL_VALIDATE -> BMC_reset -> logout) based on
publicly documented behavior. The devcontainer vBMC responder
(`test/integration/bmc/vbmc`) stubs the same endpoints but is **not** a
byte-for-byte replica of ATEN firmware. Firmware revisions vary;
undocumented quirks (multipart boundary handling, cookie scope,
validate-response shape) can break the flow against specific hardware.

Two fields of `bmc.Config` (`pkg/bmc/config.go`) decide whether the CGI
backend is used:

- `Backend` (`backend: smc-cgi` in platformd's `bmc:` block) selects it
  explicitly. This is the setting this procedure uses.
- `AllowCGIFallback` (default `false`) lets `auto` mode select it when
  the BMC is detected as Supermicro. While it is `false`, `auto` fails on
  such a BMC with `ErrAutoCertCGIGated`. platformd's YAML loader does not
  bind the key `allow_cgi_fallback` to this field, so select the backend
  with `backend: smc-cgi`.

A device profile carries neither field. `platformctl bmc cert replace`
therefore always runs in `auto` mode, with `--profile-id` as well as with
`--bmc-host`, and answers `ErrAutoCertCGIGated` for a Supermicro BMC.
The CGI flow runs when platformd provisions or renews the BMC named in
its own `bmc:` block.

## Hardware requirements

- Supermicro X10 generation board with ATEN BMC firmware
  - X10SDV-TP8F, X10SDV-4C-7TP4F, or similar
  - BMC firmware 3.x or 4.x (platform variations expected)
- Network-reachable BMC over HTTPS (port 443)
- BMC administrator credentials
- An ACME issuer platformd can reach: the `bmc:` block requires
  `certificate.acme.challenge: dns-01`
- Certificates the BMC will accept
  - Standard RSA-2048 or ECDSA P-256 leaves with valid SANs
  - CN / SAN matching the BMC's hostname or IP

## Validation procedure

### 1. Capture the baseline

Before touching anything, record the BMC's current state so you can
restore after testing:

```bash
# Export the current BMC cert (will be overwritten during test)
openssl s_client -connect <bmc-ip>:443 -showcerts </dev/null 2>/dev/null \
    | openssl x509 -outform PEM > /tmp/bmc-orig.pem
```

Note the board model and the BMC firmware version shown in the BMC web UI.

### 2. Build the vBMC

```bash
# From the repository root: build the vBMC harness binary
go build -o /tmp/vbmc ./test/integration/bmc/vbmc
```

### 3. Dry-run against the vBMC first

Confirm platformd's CGI path works against the well-behaved vBMC
before pointing it at real hardware. Start the vBMC on a local port:

```bash
VBMC_HTTPS_ADDR=:28443 VBMC_VENDOR=Supermicro /tmp/vbmc &
```

Point the `bmc:` block of a test platformd at it, then start that
platformd. The username and password are the ones the vBMC was started
with (`VBMC_IPMI_USER`, `VBMC_IPMI_PASSWORD`):

```yaml
bmc:
  address: 127.0.0.1
  port: 28443
  username: <bmc-user>
  password: "kms://<path>"
  protocol: redfish
  backend: smc-cgi
  certificate:
    acme:
      challenge: dns-01
  key:
    algorithm: ECDSA
```

At boot platformd issues a certificate and uploads it when the BMC does
not already carry the configured one, and logs
`bmc-cert-init: issued initial BMC certificate`. A failure is logged as
`bmc-cert-init: initial certificate provisioning failed` and does not
stop platformd; the renewal sweep tries again.

```bash
curl -sk https://127.0.0.1:28443/debug/stats
# Expect: "cert_replace": 1, "reset": 1

# Confirm the vBMC now serves the new cert
openssl s_client -connect 127.0.0.1:28443 -showcerts </dev/null 2>/dev/null \
    | openssl x509 -subject -issuer -noout
```

If this fails against the vBMC, **stop** -- fix the platform code
before touching hardware.

### 4. Capture a HAR trace of the platform's CGI flow

Record the exact wire bytes platformd sends so you can diff against
real-hardware behavior. Restart the vBMC, put a reverse proxy in front of
it, set `port: 28444` in the `bmc:` block and restart platformd:

```bash
mitmdump --mode reverse:https://127.0.0.1:28443 -p 28444 --ssl-insecure \
    --set hardump=/tmp/vbmc-baseline.har
```

platformd must trust the certificate the proxy presents. Save
`/tmp/vbmc-baseline.har` as the reference platform behavior. The trace
holds the BMC password and the uploaded private key: use test
credentials, and store it accordingly.

### 5. Run against the real X10

Set `address`, `port: 443` and the credentials of the real BMC in the
`bmc:` block, keep `backend: smc-cgi`, and restart platformd. Keep its log
for the record.

### 6. Verify success

Expected outcomes:

- [ ] platformd logged `bmc-cert-init: issued initial BMC certificate`
- [ ] BMC web UI responds on HTTPS after the reset (platformd polls
      for up to 5 minutes)
- [ ] New cert is served on next TLS handshake:

      ```bash
      openssl s_client -connect <bmc-ip>:443 -showcerts </dev/null 2>/dev/null \
          | openssl x509 -subject -issuer -noout
      # Expect: the BMC's subject and your ACME CA as the issuer
      ```

- [ ] Browser to `https://<bmc-ip>/` shows a valid cert chain
      anchored at your ACME CA
- [ ] IPMI over LAN still works (the cert swap must not have
      disrupted IPMI users):

      ```bash
      ipmitool -H <bmc-ip> -U ADMIN -P <pwd> chassis status
      ```

If any check fails, capture the HAR trace of the real interaction
(via mitmproxy on the platformd host) and diff against the vBMC
baseline from step 4. The diff identifies the firmware quirk to
handle in `pkg/bmc/smc/cgi_cert.go`.

### 7. Record the firmware variant

In your own change record, note:

- Board model
- Firmware version
- Validation date + operator
- Any deviations from the platform's canonical flow (even if
  tolerated -- document them so regressions are detectable)
- HAR diff attached or linked if there were any

### 8. Enable it for the validated firmware

Once a firmware version passes all checks, set `backend: smc-cgi` in the
`bmc:` block of each node whose BMC runs it:

```yaml
bmc:
  backend: smc-cgi
```

Removing the setting returns the node to `auto` mode, which fails with
`ErrAutoCertCGIGated` on a Supermicro BMC.

## Failure taxonomy

| Symptom | Likely cause | Next step |
|---|---|---|
| login.cgi returns 401 with a valid SID cookie anyway | Some ATEN firmware issues SID eagerly; check if upload_ssl still works | Fix is a successful-despite-401 tolerance in `smc/cgi_cert.go:login` |
| upload_ssl.cgi returns 500 or HTML error page | Firmware rejected the PEM format (expects DER? expects specific newline encoding?) | Capture HAR; compare multipart body byte-for-byte to vBMC baseline |
| SSL_VALIDATE returns 404 | Firmware doesn't implement this op -- already handled with tolerance in code (`ErrValidateFailed` with 404 status is swallowed) | Verify the tolerance is firing; if not, the response shape differs |
| BMC_reset.cgi returns 200 but BMC doesn't actually reset | Firmware requires a different CGI endpoint or a full IPMI cold-reset | Add a fallback via IPMI cold-reset when CGI reset doesn't produce a TLS disconnect within N seconds |
| New cert served but chain is broken | BMC stripped intermediates during validation | Send leaf-only; have platformd pre-chain at a trusted anchor the BMC already knows |
| IPMI stops working after cert swap | Firmware regenerates IPMI auth keys on cert change | Re-run `platformctl bmc user update-password` to restore known credentials |

## If validation fails

1. Open an issue with the exact firmware version and the HAR diff,
   with credentials and the private key removed
2. Do not set `backend: smc-cgi` for BMCs on that firmware
3. After a code fix, repeat the procedure from step 3

## Non-goals

- This procedure does not cover IPMI user management
  (`pkg/bmc/ipmi_user.go`)
- It does not cover other vendors' BMCs, which use the Redfish
  `CertificateService`

## References

- Wire protocol implementation: `pkg/bmc/smc/cgi_cert.go`
- Gate: `bmc.Config.AllowCGIFallback` (`pkg/bmc/config.go`), checked in `pkg/bmc/auto_cert.go`
- Test harness: `test/integration/bmc/harness.go`
- vBMC reference implementation: `test/integration/bmc/vbmc/main.go`
- Architecture overview: [BMC TLS](../architecture/bmc-tls.md)
