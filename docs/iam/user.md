# IAM — Using It

> **Status: REFERENCE** · Last verified: 2026-12-23
> Managing users, groups, roles, policies and OAuth applications. Internals are
> in [engineering.md](engineering.md); every flag is in [cli.md](cli.md).

## What this is

Users, groups, roles, authorization policies and OAuth applications, all scoped
by tenant. The identity service of the stack below stores them and makes the
decisions; the platform gives you the API, the CLI and the console for it.

## The word "tenant" means two different things

| | `platformctl tenant`, `POST /api/v1/tenants` | `platformctl iam tenant`, `POST /api/v1/iam/tenants` |
|---|---|---|
| Creates | A **platform tenant**: a VLAN, a bridge, a keyspace, a data encryption key and a quota | An **IAM scope** for users, groups, roles, policies and applications |
| Feature | [`docs/tenant/`](../tenant/) | this one |

Creating a platform tenant also creates its IAM scope, with the same ID and the
built-in roles. Creating an IAM scope creates no platform tenant. For network
and storage isolation, create the platform tenant.

## What the default backend refuses

By default the daemon runs its identity service in its own process (the
*embedded* backend). It refuses these operations; they need a remote identity
service ([configuration.md](configuration.md#iam-backend)):

- `assign-role`, `revoke-role`, and a user update that changes roles;
- adding, removing and listing group members;
- updating, validating and testing a policy;
- updating an application and rotating its secret;
- the permission check.

So with the default backend, give a user the right roles and groups when you
create it.

## Name the tenant

```bash
platformctl iam user list --tenant tenant-a
platformctl iam user get  tenant-a u-0f21
```

`create`, `update` and `list` take `--tenant`. `get`, `delete` and the role
verbs take the tenant as the first argument.

The users, roles and policies of a tenant are administered from inside that
tenant. Name the tenant you are signed in to; any other is refused, also for an
administrator of the system tenant. On the local Unix socket you act in the
system tenant, so name `system`:

```bash
platformctl iam user list --tenant system
```

For another tenant, sign in as an administrator of that tenant. The examples
below are run by an administrator of `tenant-a`.

## Users

```bash
platformctl iam user create --tenant tenant-a \
    --email ops@example.com --name "Ops" \
    --roles operator --groups platform-ops \
    --attributes department=infra,region=eu

platformctl iam user get    tenant-a u-0f21
platformctl iam user list   --tenant tenant-a
platformctl iam user update --tenant tenant-a --user-id u-0f21 --name "Operations"
platformctl iam user delete tenant-a u-0f21
```

**`update --roles` replaces the roles; it does not add to them.** With a remote
backend:

```bash
# Leaves the user with admin only
platformctl iam user update --tenant tenant-a --user-id u-0f21 --roles admin

# Adds admin to the roles that the user has
platformctl iam user assign-role tenant-a u-0f21 admin
```

`update` does not change the groups of a user. It changes attributes only with
a remote backend.

## Groups

```bash
platformctl iam group create platform-ops --tenant tenant-a --name "Platform Ops"
platformctl iam group list --tenant tenant-a
platformctl iam group get  tenant-a platform-ops
```

The CLI cannot change group membership: `add-member` and `remove-member` are
not implemented. With a remote backend, use REST:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
    https://platform.example.com/api/v1/iam/tenants/tenant-a/groups/platform-ops/members/u-0f21
curl -s -X DELETE -H "Authorization: Bearer $TOKEN" \
    https://platform.example.com/api/v1/iam/tenants/tenant-a/groups/platform-ops/members/u-0f21
```

## Roles

```bash
platformctl iam role list --tenant tenant-a
platformctl iam role create device-reader --tenant tenant-a \
    --name "Device reader" --permissions device:read
```

A tenant created as a platform tenant has the built-in roles, among them
`admin`, `operator`, `user` and `auditor`.

## Policies

Create policies through the web REST API. `platformctl iam policy create` and
`platformctl iam policy test` are refused on every backend.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    https://platform.example.com/api/v1/iam/tenants/tenant-a/policies \
    -d '{
      "name": "device-readers",
      "description": "Read devices",
      "priority": 100,
      "spec_yaml": "rules:\n  - name: read-devices\n    effect: allow\n    actions: [read, list]\n    resources: [\"devices/*\"]\n"
    }'
```

Only the rules of the document are used. A rule with conditions or subjects of
its own is refused. A document without rules creates a policy that denies every
action. The rules are in
[configuration.md](configuration.md#policy-document).

The rules of a stored policy cannot be changed. Delete the policy and create it
again.

With a remote backend, test a stored policy against one request:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    https://platform.example.com/api/v1/iam/tenants/tenant-a/policies/test \
    -d '{"policy_name": "device-readers", "subject_id": "u-0f21", "action": "read", "resource": "devices/d-01"}'
```

`platformctl iam policy validate --tenant tenant-a --file policy.yaml` checks a
document without storing it, also with a remote backend. An invalid document is
a normal answer: the command reports it and exits 0.

## OAuth applications

```bash
platformctl iam app register --tenant tenant-a --name "Ops Console" \
    --redirect-uris https://console.example.com/callback
platformctl iam app list --tenant tenant-a
platformctl iam app rotate-secret tenant-a c-9a3f
```

`--grant-types` defaults to `authorization_code` and `--response-types` to
`code`.

A remote backend returns the client secret once, at registration and at each
rotation. Save it then: no command shows it again. A rotation replaces the old
secret. The embedded backend returns no secret.

## Where users come from

You can create users directly. Users also arrive through **WebAuthn
registration**; the platform copies such a user into the IAM scope of its
tenant, so that `platformctl iam user list` shows it.

For a user who creates a new tenant, the copy is part of the registration. If
the IAM scope cannot take the user, the registration fails, and neither the
user nor the tenant remains. Try again when IAM is reachable.

A user who joins an existing tenant by invitation is copied at the next start of
the daemon.

When the daemon starts, it copies every platform user that is missing from its
IAM scope, in the background. The log line `IAM user reconcile finished` counts
the users scanned, present, copied and failed. Each failure has its own line,
`IAM reconcile failed to mirror user`, with the `user_id`. A restart tries the
failures again.

## Tokens

IAM does not issue or revoke tokens; those calls are refused on every
transport. The broker issues platform tokens ([api.md](api.md)).

A caller needs the `iam:read`, `iam:write` or `iam:delete` scope for the IAM
calls it makes over gRPC, QUIC and MCP. The web REST API needs the `admin` role.
A caller bound to one tenant is served only from that tenant,
except for creating and listing tenant records.

## Troubleshooting

**A user's roles disappeared after an update.**
`update --roles` replaces the roles. Name all of them, or use `assign-role`.

**A command fails with "unknown method" or a REST call answers 501.**
The embedded backend does not serve the operation. See
[What the default backend refuses](#what-the-default-backend-refuses).

**`iam group add-member` says that it is not implemented.**
Use the REST route or the MCP tool, with a remote backend.

**A user registered but is not in `iam user list`.**
Restart the daemon: it copies the missing users. If the user is still missing,
the log line `IAM reconcile failed to mirror user` names the user and the
cause.

**Registration fails with "failed to mirror user ... into IAM tenant".**
The IAM scope refused the new owner, and the registration was undone. The log
line `failed to mirror new owner into IAM tenant` has the cause. The cause
`role not found` means that the tenant has no role of that name or ID.

**A REST call acted on the wrong tenant.**
The routes without a tenant in the path (`/api/v1/iam/users` and the others)
take it from the `tenant_id` query parameter or from your session. Use
`/api/v1/iam/tenants/{tenant}/users`.

**A new tenant has no VLAN and no encryption key.**
It is an IAM scope, not a platform tenant. See the top of this page.

**Every IAM command fails with "IAM service not available".**
The daemon runs without its identity service. See
[configuration.md](configuration.md#troubleshooting).

## Where to go next

- [cli.md](cli.md): every verb and flag
- [api.md](api.md): every capability on every transport
- [configuration.md](configuration.md): the backend and the policy document
- [architecture.md](architecture.md): what this repository owns
- [`docs/tenant/`](../tenant/): platform tenants
- [`docs/auth/`](../auth/): login, passkeys, certificates and invitations
- [`docs/tenant/api.md`](../tenant/api.md): how the first owner of a new tenant
  is invited
