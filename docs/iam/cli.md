# IAM — CLI

> **Status: NORMATIVE** · Scope: `platformctl iam` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The commands are in `pkg/cli/commands/iam/`.

## 1. Command group

```
platformctl iam
    user     Manage users
    group    Manage groups
    role     Manage roles
    tenant   Manage IAM tenants
    policy   Manage authorization policies
    app      Manage OAuth applications
    permission  Ask for authorization decisions
    token    Inspect access tokens
```

**Every tenant-scoped verb names its tenant.** `get`, `delete` and the verbs
that act on one user, group member or application secret take `<tenant-id>` as a
positional argument. The others take `--tenant` (required). `iam tenant` manages
the tenants themselves: `create` and `update` take `--id`, and `list` takes no
tenant.

**`list` pages by page number.** `--page` counts from 1. A page holds at most
1000 entries.

**The IAM backend decides which verbs work.** The default embedded backend
refuses the verbs marked *remote* in the tables below; they need a remote
go-quicbaas ([architecture.md](architecture.md#what-the-embedded-backend-refuses)).

With `--transport rest`, the CLI has no route for `iam policy`, `iam app` and `iam token`;
the other groups work.

### Global flags

Precedence is flag, then environment, then config file, then default. The flags
are registered in `pkg/cli/commands/root.go`.

| Flag | Short | Type | Default | Environment |
|---|---|---|---|---|
| `--config` | `-c` | string | `~/.platformctl/config.yaml` | `PLATFORMCTL_CONFIG` |
| `--context` | | string | current context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` | from the context | `PLATFORMCTL_TRANSPORT` |
| `--server` | | string | from the context | `PLATFORMCTL_SERVER` |
| `--server-name` | | string | none | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | `table`, `json`, `yaml` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | bool | `false` | |
| `--no-color` | | bool | `false` | `NO_COLOR` |

### Short forms

- `group` and `role`: `-t` for `--tenant`, `-n` for `--name`, `-d` for
  `--description`.
- `role create` and `role update`: `-p` for `--permissions`.
- `list` on `user`, `group`, `role`, `tenant` and `policy`: `-p` for `--page`,
  `-s` for `--page-size`.

No other `iam` flag has a short form.

### Errors

A failed command prints `Error: <message>` to standard error and exits 1. A
missing required flag is reported by Cobra on `group` and `role`
(`required flag(s) "tenant" not set`) and by a typed error on the other groups,
for example `ErrMissingTenantID` or `ErrMissingEmail`.

## 2. `platformctl iam user`

| Verb | Arguments | Backend |
|---|---|---|
| `create` | flags | any |
| `get` | `<tenant-id> <user-id>` | any |
| `list` | flags | any |
| `update` | flags | any; a change of roles is *remote* |
| `delete` | `<tenant-id> <user-id>` | any |
| `assign-role` | `<tenant-id> <user-id> <role>` | *remote* |
| `revoke-role` | `<tenant-id> <user-id> <role>` | *remote* |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant` | create, list, update | string | required | Tenant ID |
| `--user-id` | update | string | required | User ID |
| `--email` | create | string | required | Email address |
| `--email` | update | string | none | New email address |
| `--email` | list | string | none | Filter by email |
| `--name` | create, update | string | none | Display name |
| `--roles` | create, update | comma-separated | none | Role names or role IDs |
| `--groups` | create, update | comma-separated | none | Group IDs. No effect on `update` |
| `--attributes` | create, update | `key=value`, comma-separated | none | Attributes. No effect on `update` with the embedded backend |
| `--role` | list | string | none | Filter by role ID |
| `--group` | list | string | none | Filter by group ID |
| `--page` | list | uint32 | `1` | Page number |
| `--page-size` | list | uint32 | `50` | Entries per page |

`update --roles` replaces the user's roles: `--roles admin` on a user who has
`admin` and `operator` leaves `admin`. `update` without `--roles` leaves the
roles alone. `assign-role` adds one role.

A role that the tenant does not hold is refused as not found, and nothing is
changed.

```bash
platformctl iam user create --tenant tenant-a --email ops@example.com \
    --name "Ops" --roles operator --groups platform-ops
platformctl iam user get tenant-a u-0f21
platformctl iam user list --tenant tenant-a --group platform-ops
platformctl iam user update --tenant tenant-a --user-id u-0f21 --name "Operations"
platformctl iam user assign-role tenant-a u-0f21 admin
platformctl iam user revoke-role tenant-a u-0f21 admin
platformctl iam user delete tenant-a u-0f21
```

## 3. `platformctl iam group`

| Verb | Arguments | Backend |
|---|---|---|
| `create` | `<group-id>` | any |
| `get` | `<tenant-id> <group-id>` | any |
| `list` | flags | any |
| `update` | `<group-id>` | any |
| `delete` | `<tenant-id> <group-id>` | any |
| `add-member` | `<tenant-id> <group-id> <user-id>` | **not implemented** |
| `remove-member` | `<tenant-id> <group-id> <user-id>` | **not implemented** |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant`, `-t` | create, list, update | string | required | Tenant ID |
| `--name`, `-n` | create, update | string | none | Group name |
| `--description`, `-d` | create, update | string | none | Description |
| `--page`, `-p` | list | uint32 | `1` | Page number |
| `--page-size`, `-s` | list | uint32 | `50` | Entries per page |

`update` keeps the stored value of a flag that is not given.

**The CLI cannot change group membership.** `add-member` and `remove-member`
return `ErrGroupMembershipNotImplemented` and send no request. With a remote
backend, use the REST route or the MCP tools `iam_add_group_member` and
`iam_remove_group_member`:

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
    https://platform.example.com/api/v1/iam/tenants/tenant-a/groups/platform-ops/members/u-0f21
```

With the embedded backend, a user gets groups only at creation
(`iam user create --groups`).

```bash
platformctl iam group create platform-ops --tenant tenant-a --name "Platform Ops"
platformctl iam group get tenant-a platform-ops
platformctl iam group list --tenant tenant-a
platformctl iam group update platform-ops --tenant tenant-a --description "On call"
platformctl iam group delete tenant-a platform-ops
```

## 4. `platformctl iam role`

| Verb | Arguments | Backend |
|---|---|---|
| `create` | `<role-id>` | any |
| `get` | `<tenant-id> <role-id>` | any |
| `list` | flags | any |
| `update` | `<role-id>` | any |
| `delete` | `<tenant-id> <role-id>` | any |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant`, `-t` | create, list, update | string | required | Tenant ID |
| `--name`, `-n` | create, update | string | none | Role name |
| `--description`, `-d` | create, update | string | none | Description |
| `--permissions`, `-p` | create, update | list, comma-separated | none | Permissions |
| `--page`, `-p` | list | uint32 | `1` | Page number |
| `--page-size`, `-s` | list | uint32 | `50` | Entries per page |

`update` keeps the stored value of a flag that is not given.

```bash
platformctl iam role create device-reader --tenant tenant-a \
    --name "Device reader" --permissions device:read
platformctl iam role get tenant-a device-reader
platformctl iam role list --tenant tenant-a
platformctl iam role update device-reader --tenant tenant-a --description "Read only"
platformctl iam role delete tenant-a device-reader
```

## 4a. `platformctl iam tenant`

IAM tenants: the scope that every other `iam` verb names. A platform tenant,
with its network and keys, is made by `platformctl tenant`
([`docs/tenant/`](../tenant/)).

| Verb | Arguments | Backend |
|---|---|---|
| `create` | flags | any |
| `get` | `<tenant-id>` | any |
| `list` | flags | any |
| `update` | flags | any |
| `delete` | `<tenant-id>` | any |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--id` | create, update | string | required | Tenant ID |
| `--name` | create, update | string | none | Tenant name |
| `--max-users` | create, update | int32 | `0` | Maximum number of users; `0` sets no limit on create and keeps the current limit on update. No effect with the embedded backend |
| `--mfa-required` | create, update | bool | `false` | Require MFA. No effect with the embedded backend |
| `--page`, `-p` | list | uint32 | `1` | Page number |
| `--page-size`, `-s` | list | uint32 | `50` | Entries per page |

`update` reads the tenant first and keeps every value whose flag is not given.

```bash
platformctl iam tenant create --id acme --name "Acme Corp"
platformctl iam tenant get acme
platformctl iam tenant list
platformctl iam tenant update --id acme --name "Acme Corporation"
platformctl iam tenant delete acme
```

## 5. `platformctl iam policy`

| Verb | Arguments | Backend |
|---|---|---|
| `create` | flags | **always refused**, see below |
| `get` | `<tenant-id> <policy-name>` | any |
| `list` | flags | any |
| `update` | flags | *remote* |
| `delete` | `<tenant-id> <policy-name>` | any |
| `validate` | flags | *remote* |
| `test` | flags | **always refused**, see below |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant` | create, list, update, validate, test | string | required | Tenant ID |
| `--name` | create, update | string | required | Policy name |
| `--file` | create, validate | path | required | Policy YAML file |
| `--file` | update | path | none | No effect: the rules do not change |
| `--description` | create, update | string | none | Description. On `update`, leaving it out clears it |
| `--priority` | create, update | int32 | `0` | Priority. On `update`, leaving it out sets 0 |
| `--labels` | create, update | `key=value`, comma-separated | none | Labels |
| `--subject` | test | string | required | Subject ID |
| `--action` | test | string | required | Action |
| `--resource` | test | string | required | Resource |
| `--roles` | test | comma-separated | none | Roles of the subject |
| `--groups` | test | comma-separated | none | Groups of the subject |
| `--context` | test | `key=value`, comma-separated | none | Context attributes |
| `--page`, `-p` | list | uint32 | `1` | Page number |
| `--page-size`, `-s` | list | uint32 | `50` | Entries per page |

**`create` and `test` do not work.** The request that they send lacks a field
that the IAM client requires. `create` fails with "at least one rule is
required", and `test` with "policy name is required", on every backend. Create
and test policies through the web REST API
([user.md](user.md#policies)).

`validate` prints an error line for an invalid policy and exits 0: the request
succeeded, and the answer was no.

With the embedded backend, `get` and `list` do not return the policy document.

```bash
platformctl iam policy get tenant-a device-readers
platformctl iam policy list --tenant tenant-a
platformctl iam policy validate --tenant tenant-a --file device-readers.yaml
platformctl iam policy update --tenant tenant-a --name device-readers \
    --description "Read devices" --priority 100
platformctl iam policy delete tenant-a device-readers

# Refused:
platformctl iam policy create --tenant tenant-a --name device-readers --file device-readers.yaml
platformctl iam policy test --tenant tenant-a --subject u-0f21 --action read --resource devices/d-01
```

## 6. `platformctl iam app`

| Verb | Arguments | Backend |
|---|---|---|
| `register` | flags | any |
| `get` | `<tenant-id> <client-id>` | any |
| `list` | flags | any |
| `update` | flags | *remote* |
| `delete` | `<tenant-id> <client-id>` | any |
| `rotate-secret` | `<tenant-id> <client-id>` | *remote* |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant` | register, list, update | string | required | Tenant ID |
| `--client-id` | update | string | required | Client ID |
| `--name` | register | string | required | Application name |
| `--name` | update | string | none | New name |
| `--redirect-uris` | register, update | comma-separated | none | Redirect URIs |
| `--grant-types` | register | comma-separated | `authorization_code` | OAuth grant types |
| `--grant-types` | update | comma-separated | none | New grant types |
| `--response-types` | register | comma-separated | `code` | OAuth response types |
| `--response-types` | update | comma-separated | none | New response types |
| `--resource-prefix` | register, update | string | none | No effect: the daemon does not pass it on |
| `--page` | list | uint32 | `1` | Page number |
| `--page-size` | list | uint32 | `50` | Entries per page |

`register` and `rotate-secret` print the client secret when the backend returns
one, and no verb shows it again. The embedded backend returns no secret.
Rotation replaces the old secret.

```bash
platformctl iam app register --tenant tenant-a --name "Ops Console" \
    --redirect-uris https://console.example.com/callback
platformctl iam app get tenant-a c-9a3f
platformctl iam app list --tenant tenant-a
platformctl iam app update --tenant tenant-a --client-id c-9a3f --name "Console"
platformctl iam app rotate-secret tenant-a c-9a3f
platformctl iam app delete tenant-a c-9a3f
```

## 6a. `platformctl iam permission`

| Verb | Arguments | Backend |
|---|---|---|
| `check` | flags | *remote* |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--tenant` | check | string | required | Tenant ID |
| `--subject` | check | string | required | Subject ID |
| `--action` | check | string | required | Action |
| `--resource` | check | string | required | Resource |
| `--roles` | check | comma-separated | none | Roles of the subject |
| `--groups` | check | comma-separated | none | Groups of the subject |
| `--request-context` | check | `key=value`, comma-separated | none | Attributes of the request |
| `--attributes` | check | `key=value`, comma-separated | none | Attributes of the subject |

`check` prints the decision, and the policy and the rule that matched.

**A denied answer is a decision, and exits 0.** A script reads `allowed` of the
JSON output, not the exit status. When the daemon gives no decision, for
example because the backend refuses the check or cannot be reached, the command
prints an error that starts with "no decision", exits 1 and prints no decision.

```bash
platformctl iam permission check --tenant tenant-a --subject u-0f21 \
    --action read --resource devices/d-01
platformctl iam permission check --tenant tenant-a --subject u-0f21 \
    --roles device-reader --action read --resource devices/d-01 --output json
```

## 6b. `platformctl iam token`

| Verb | Arguments | Backend |
|---|---|---|
| `verify` | flags | any |

| Flag | Verbs | Type | Default | Meaning |
|---|---|---|---|---|
| `--token-file` | verify | path | required | File that holds the token; `-` reads standard input |

`verify` prints the subject, the tenant, the scopes and the expiry of a valid
token. A token that is not valid is an error with the reason, and exits 1:
`malformed`, `expired`, `bad_signature`, `revoked`, `wrong_issuer`,
`wrong_audience` or `rejected`.

The token is no command-line argument, because other users of the machine can
read those. No output or error shows it. With `--transport rest` the CLI has no
route for `verify`.

```bash
platformctl iam token verify --token-file ./TOKEN
platformctl iam token verify --token-file - < ./TOKEN
```

## 7. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Create or test a policy | Web REST API |
| Add or remove a group member | REST, gRPC, QUIC, MCP, with a remote backend |
| Authenticate, create a token, revoke a token | Nothing: IAM refuses them on every transport. The broker issues tokens ([api.md](api.md)) |
