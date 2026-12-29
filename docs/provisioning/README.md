# Device Provisioning

> **Status: REFERENCE** · Last verified: 2026-12-27
> How a bare machine becomes a platform device: an index of this folder.

| Page | What it holds |
|---|---|
| [user.md](user.md) | The steps: profile, credential, ISO, install, authorization, troubleshooting |
| [cli.md](cli.md) | `platformctl provision`, `install`, `iso` and `pxe` |
| [api.md](api.md) | Every operation on every transport, scopes and error mapping |
| [architecture.md](architecture.md) | The trust problem before enrollment and how it is solved |
| [engineering.md](engineering.md) | Packages, invariants, configuration keys, tests |
| [config-delivery.md](config-delivery.md) | Fetching a configuration before enrollment: EAB, EK binding, remote signing |
| [client.md](client.md) | The Go client for profile fetch and activation over mTLS |

Related: [bootstrap](../bootstrap/user.md) for building a new cluster with one
command, [BMC](../bmc/) for power, boot device and virtual media,
[installer](../installer/user.md), [iPXE](../ipxe/) for network boot,
[ACME](../ca/acme.md) for certificate enrollment.

## The two phases

**Before enrollment.** The machine has no identity. It gets a configuration,
installs the operating system and enrolls over ACME, which gives it an IDevID
certificate.

**After enrollment.** platformd on the device fetches the device profile and
activates the device over mTLS, presenting the IDevID. The IDevID private key
never leaves the TPM and no key file is involved
([device architecture §4.4](../device/architecture.md#44-activation-identity-becomes-network-access)).
The device serial comes from the verified client certificate, never from the
request body.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/v1/device/profile` | GET | Fetch the device profile |
| `/api/v1/device/activate` | POST | Activate the device |
| `/api/v1/device/heartbeat` | POST | Report that the device is alive |

## Network settings a device receives

They come from its device profile: the post-enrollment network config is served
as `admittedNetwork` (with its ACLs) and the enrollment network config as
`provisioningNetwork` (`ProfileFromDeviceProfile`,
`pkg/webservice/v1/device/profile_service.go`).
`GET /api/v1/device/profile` answers:

```json
{
  "serialNumber": "DEVICE-001",
  "admittedNetwork": {
    "vlan": 100,
    "useDHCP": true,
    "gateway": "198.51.100.1",
    "dns": ["192.0.2.2"]
  },
  "acls": [
    {"name": "acl-0", "priority": 100, "match": {"dst_port": "443"}, "action": "allow"}
  ]
}
```
