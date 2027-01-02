# Device Provisioning Client Example

This example demonstrates how to use the provisioning client to perform device enrollment and network activation using mTLS authentication with IDevID certificates.

## Overview

The provisioning client enables devices to:
1. Fetch their device profile from the provisioning server
2. Signal activation readiness
3. Learn the result: `activated`, when the server moved the port to the device's network, or `quarantined`, when it did not

> **Loading the certificate is not implemented in this example.** `parsePEMBlock`
> in `main.go` always returns an error, so the program exits with
> `Failed to load certificate`. Implement it with `pem.Decode` from
> `encoding/pem` before you run the commands below.

## Prerequisites

- IDevID certificate (issued via ACME enrollment)
- IDevID private key
- CA certificate bundle (for server verification)
- Running provisioning server

## Building

```bash
go build -o provisioning-client main.go
```

## Usage

### Basic Usage

Fetch profile and activate device:

```bash
./provisioning-client \
  -server https://provisioning.example.com:8443 \
  -cert /path/to/idevid.pem \
  -key /path/to/idevid-key.pem \
  -ca /path/to/ca-bundle.pem
```

### Fetch Profile Only

Fetch device profile without activating:

```bash
./provisioning-client \
  -server https://provisioning.example.com:8443 \
  -cert /path/to/idevid.pem \
  -key /path/to/idevid-key.pem \
  -ca /path/to/ca-bundle.pem \
  -profile-only
```

### Advanced Options

```bash
./provisioning-client \
  -server https://provisioning.example.com:8443 \
  -cert /path/to/idevid.pem \
  -key /path/to/idevid-key.pem \
  -ca /path/to/ca-bundle.pem \
  -timeout 60s \
  -retries 5 \
  -retry-delay 10s
```

## Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `-server` | Provisioning server URL | `https://localhost:8443` |
| `-cert` | Path to IDevID certificate (PEM) | Required |
| `-key` | Path to IDevID private key (PEM) | Required |
| `-ca` | Path to CA certificate bundle (PEM) | Required |
| `-timeout` | Request timeout | `30s` |
| `-retries` | Total number of attempts, at least 1 | `3` |
| `-retry-delay` | Delay after the first failure; it doubles after each further failure | `5s` |
| `-profile-only` | Fetch profile only, don't activate | `false` |

The client requires TLS 1.3 and always verifies the server against the `-ca` bundle. It logs JSON to standard error.

## Error Handling

The example includes automatic retry logic with exponential backoff. If provisioning fails, it will:

1. Log the error
2. Wait `-retry-delay`, doubled after each further failure
3. Try again, up to `-retries` attempts in total
4. Exit with an error if every attempt fails

`SIGINT` and `SIGTERM` stop it.

## Integration with Device Startup

This client can be integrated into device startup scripts:

```bash
#!/bin/bash
# /etc/init.d/device-provisioning

CERT_PATH="/etc/pki/idevid.pem"
KEY_PATH="/etc/pki/idevid-key.pem"
CA_PATH="/etc/pki/ca-bundle.pem"
SERVER="https://provisioning.example.com:8443"

# Run provisioning client
/usr/local/bin/provisioning-client \
  -server "$SERVER" \
  -cert "$CERT_PATH" \
  -key "$KEY_PATH" \
  -ca "$CA_PATH" \
  -retries 10 \
  -retry-delay 30s

# Check exit status
if [ $? -eq 0 ]; then
    echo "Device provisioning successful"
    exit 0
else
    echo "Device provisioning failed"
    exit 1
fi
```

The client also exits with `0` when the server answers `quarantined`. To tell the two results apart, read the `Status` entry in its log.

## See Also

- [Provisioning Client Documentation](../../docs/provisioning/client.md)
- [ACME Enrollment](../../docs/ca/acme.md)
- [Device activation](../../docs/device/architecture.md#44-activation-identity-becomes-network-access)
