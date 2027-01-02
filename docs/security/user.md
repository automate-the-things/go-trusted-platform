# Security Primitives and Policy Engine — Using It

> **Status: NORMATIVE** · Scope: `pkg/security/`, `pkg/policy/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## What this covers, and what it does not

This section is the platform's **local policy engine** — an embedded Open Policy
Agent runtime with built-in Rego policies — plus the rate limiter of the web
listeners.

If you came here looking for something else:

| You want | Go to |
|---|---|
| Logging in, certificates, tokens | [`docs/auth/`](../auth/) |
| Users, roles, permissions, who-may-do-what | [`docs/iam/`](../iam/) |
| Keys and encryption | [`docs/kms/`](../kms/) |
| Issuing certificates | [`docs/ca/`](../ca/) |
| Whether a node or workload is trustworthy | [`docs/attestation/`](../attestation/) |
| Keeping secrets out of config files | [`docs/secrets/`](../secrets/) |
| Edge gateway routing and authorization | [`docs/proxy/`](../proxy/) |

---

## The policy engine, in one paragraph

The gateway can require that a request pass a **Rego policy** before it is
proxied, the VPN service checks a client's posture with one, and the SDN asks
one whether to admit a port. The built-in policies are compiled into the
binary, so a node with no configuration still has them. On the gateway's proxy
you can override any of them by putting a file with the same name into a policy
directory.

**The default is deny.** A policy that does not explicitly allow, denies.

---

## The eleven built-in policies

| File name | Rego package | Decides | Used by |
|---|---|---|---|
| `proxy_authz.rego` | `proxy.authz` | Whether a proxied request's evidence is acceptable: it needs a client zone and a route, and refuses the zone `quarantine` | A proxy route that names it |
| `vpn_posture.rego` | `vpn.posture` | Whether a remote-access VPN client's posture is acceptable; tenants replace it through the posture-policy API ([`docs/vpn/`](../vpn/)) | The VPN service |
| `sdn_port.rego` | `sdn.port` | Whether an SDN port is admitted, and to which zone | The SDN port authenticator ([`docs/sdn/`](../sdn/)) |
| `host.rego` | `attestation.host` | Whether the Verifier accepted a host's evidence and its firmware is new enough | No component |
| `vm.rego` | `attestation.vm` | Whether the Verifier accepted a VM's evidence and the VM is named | No component |
| `container.rego` | `attestation.container` | Whether container evidence is acceptable | No component |
| `image.rego` | `attestation.image` | Whether image evidence is acceptable | No component |
| `quote.rego` | `attestation.quote` | Whether a TPM quote is acceptable | No component |
| `container_image_signature.rego` | `container.builtin.image_signature` | Whether a container image's signature evidence is acceptable | No component |
| `container_privileged.rego` | `container.builtin.privileged` | Whether a container's privilege settings are acceptable | No component |
| `container_resource_limits.rego` | `container.builtin.resource_limits` | Whether a container's resource limits are acceptable | No component |

A proxy route can name any of them; the ones marked "No component" expect
other evidence than the proxy sends.

`host.rego` and `vm.rego` compare no measurement. They read the Verifier's
result from `input.verifier_result`:

```json
{"verifier_result": {"verified": false, "checks": [{"name": "pcrs", "reason": "PCR 7 does not match"}]}}
```

| `input.verifier_result` | Answer | Violations |
|---|---|---|
| Absent, or not an object | Refused | `No result of the Verifier provided` |
| `verified` is anything but the boolean `true` | Refused | `The Verifier did not accept the evidence`, and `Verifier check <name>: <reason>` for each entry of `checks` with a reason |
| `verified` is `true` | Allowed, when the policy's other rules hold | None from the result |

The other rules are `data.firmware_requirements.min_version` for `host.rego`,
and `input.vm_id` and `input.vm_name` for `vm.rego`. Reference values are kept
with the Verifier: `data.golden_pcrs`, `data.expected_launch_measurement` and
`data.expected_runtime_measurement` have no effect.

`vm.rego` reports a violation when `data.require_confidential_vm` is `true` and
the VM is not confidential. A VM is confidential only when
`input.appraised_platform_class`, the platform class the verifier appraised, is
in the list `data.confidential_platform_classes`. The VM's own statement (such
as `sev_enabled` or `tdx_enabled`) is ignored, and an empty or absent list makes
no class confidential. The requirement appears in `violations` only: it does not
change `allow`. An override of `vm.rego` that reads the old flags must
be moved to these names.

The **file name** (without `.rego`) is the policy's name — what a route's
`auth.opa-policy` refers to. The **Rego package** determines where the engine
looks for the `allow` and `violations` rules.

---

## Turning it on for the gateway

```yaml
proxy:
  opa:
    enabled: true
    policy-dir: /etc/gatewayd/policies   # optional
```

`enabled` is `false` by default and `policy-dir` has no default.

Then name a policy on a route's `auth.opa-policy`. A route with no policy name
is not policy-checked at all.

Leaving `policy-dir` unset is fine — the built-in policies still load.

---

## Overriding a built-in policy

Write a file with the **same name** into `policy-dir`:

```bash
sudo install -d -m 0750 /etc/gatewayd/policies
sudo install -m 0640 ./proxy_authz.rego /etc/gatewayd/policies/proxy_authz.rego
sudo rc-service gatewayd restart
```

A directory policy wins; the built-in of the same name is skipped.

Every policy needs two rules in its package:

```rego
package proxy.authz

default allow := false

allow if {
    input.client.zone == "platform"
    input.request.method == "GET"
}

violations contains msg if {
    not allow
    msg := "zone not permitted for this method"
}
```

The proxy sends this input:

| Object | Fields |
|---|---|
| `input.client` | `id`, `zone`, `device_id`, `attested`, `auth_method` |
| `input.route` | `id`, `hosts`, `path_prefix`, `backend_zone` |
| `input.request` | `method`, `path`, `host` |

`allow` is the decision. `violations` is the explanation — logged
server-side, and **never returned to the client**.

---

## Three things that will catch you out

**1. Policies load once, at startup.** The engine has a file watcher; the
gateway does not use it. Editing a policy on a running gateway changes nothing
until you restart it.

**2. A broken policy stops the gateway from starting.** Validate before you
deploy:

```bash
opa check ./proxy_authz.rego
opa eval -d ./proxy_authz.rego -i ./input.json 'data.proxy.authz.allow'
```

Note that this is upstream OPA tooling. **There is no `platformctl` verb for
these policies** — no list, no test, no reload. [cli.md](cli.md).

**3. A policy that forgets `default allow := false` still denies.** The engine
applies its configured default action when `allow` produces no result, and the
gateway always uses `deny`. Write the
`default` line anyway — it makes the intent readable.

---

## `attestation.policy` does not configure the gateway

The platform configuration has an `attestation.policy` section with `engine`,
`policy-dir` and `default-action`. Its values are checked when the
configuration is validated, and no component evaluates policies from it.
Configure the gateway's policies under `proxy.opa`.

---

## Protect the policy directory

Anything in `policy-dir` that parses as Rego is compiled and can override a
built-in policy. Write access to that directory is write access to the gateway's
request policy: keep it, and the files in it, writable by root only.

---

## Troubleshooting

**The gateway will not start, complaining about a policy.**
Either the directory does not exist, a file does not parse,
or the set does not compile. `opa check` the directory.

**A request is denied and you cannot see why.**
Violations are logged server-side, never returned. Look in the gateway's logs
for `proxy: opa policy denied request`. The two reasons are `opa_denied` (the policy said no) and
`opa_error` (evaluation failed — treated as a denial).

**A policy change did nothing.**
Restart. Policies load once at startup.

**Everything is denied after adding a policy.**
`allow` is never satisfied, or your policy has no rule named `allow`. `opa eval` the same
input document against the file.

**You edited a built-in policy and it came back.**
The built-ins are compiled into the binary. To change one, put a file with the
same name in `policy-dir` — that overrides it. Editing the source requires a
rebuild.

---

## Rate limits

Every web listener can limit requests per source address with a `rate-limit:`
block:

```yaml
rate-limit:
  requests-per-second: 50
  burst: 100
```

An edge listener with no block gets the values above. Any other listener with no
block is not limited. `requests-per-second: 0` turns the limit off. `POST /init`
has its own attempt budget, which is not configurable.

The platform also contains an input-validation library that no component uses.
[architecture.md](architecture.md) §3.

---

## Where to go next

- [architecture.md](architecture.md) — default-deny and the trust boundary around the policy directory
- [engineering.md](engineering.md) — the engine's exported surface and error semantics
- [api.md](api.md) — what is on a transport and what is not
- [`docs/proxy/`](../proxy/) · [`docs/attestation/`](../attestation/) · [`docs/iam/`](../iam/)
