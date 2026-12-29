# The provider suite

The provider suite checks that a running node keeps the platform's contract and
can host workloads for others. The checks are in the SDK, in
`sdk/go/conformance/provider`. `platformctl conformance provider` runs them.

The suite only reads. It changes nothing on the node and creates no
credential, so it can run against a node in production.

## Run it

```bash
# The node of the active context
platformctl conformance provider

# Another node, over another transport, for a script
platformctl conformance provider --server node1.example.com:9443 --transport grpc --output json
```

The command connects as every other `platformctl` command does: with the
context, the certificate authority, the client certificate and the token that
you configured. It asks the node on the one transport of the context. To check
every transport, run it once for each. It refuses the embedded transport, which
would start a node of its own instead of asking a running one.

Use an identity that may read every service. With less, the suite can still say
that a service answers, but not that its read succeeds.

The exit code is zero only when at least one check passed and none failed.

## What it checks

| Check | It passes when |
| --- | --- |
| `node-answers` | the node answers on the transport |
| `contract-number` | the node's `wire_version` is the number the suite knows |
| `node-health` | the node says that it is healthy as a whole |
| `component-health` | none of the node's components is degraded or unhealthy |
| `service/<name>` | the service answers a read, or says that it is not configured |

There is one `service/<name>` check for each service in the platform's
protobuf files. A hosting node must have these services configured
(`provider.HostingServices`):

- `PlatformDaemon`, `PlatformIAMService` and `TenantService`: the node itself,
  its identities and its tenants
- `ComputeService` and `SDNService`: the workload and its network
- `AttestationService`, `TPMService`, `KeyManagementService` and `CAService`:
  the proof of what the node booted, and the keys and certificates it uses

For any other service, "not configured" is a good answer. The suite reads it
from the error's typed reason, `SERVICE_NOT_CONFIGURED`, and never from the
text of the message. The reason counts only on an error with the code
`Unavailable`, which is status 503 over REST. With any other code the check
fails.

## Read the report

Each check has a result and, where it needs one, a reason.

| Result | Meaning |
| --- | --- |
| `passed` | The check ran and held. A reason tells what the node answered, for example that the service refused the caller for lack of permission. |
| `failed` | The check did not hold, or the node could not be asked. A node that cannot be reached fails every check. |
| `skipped` | The check could not be asked on this transport. The reason says why. It does not count as passed. |

A service that refuses the caller for lack of permission does answer, so its
check passes and the reason says so. A service that has no read without
arguments is asked with an empty argument. Its refusal of that argument is its
answer. Two more refusals are answers, each for its own service only:

- `IDevIDService` says that the node has no IDevID. The node says so only when
  it looked and found none. An IDevID that it could not read fails the check.
- `InvitationService` says that the question names no tenant.

A node that does not have the method, or over REST the route, fails the check.

Some checks need a certain transport:

- The SDK does not carry every service on every transport. The reason names the
  transports to use.
- Over REST a node does not serve the reads of `EABService`, `GatewayService`,
  `IDevIDService`, `InvitationService` and `OverlayService`. The suite skips
  these checks there. Any other route that is missing fails its check.
- When the node sends the health of no component, the suite skips
  `component-health`. Use gRPC or the Unix socket for an answer.
- QUIC and MCP do not carry the typed reason. When an optional service is
  unavailable there, the suite cannot tell "not configured" from "broken", and
  it skips the check. Use gRPC, REST or the Unix socket for an answer.
- `ProvisioningGateway` has no client in the SDK, so its check is always
  skipped.

With `--output json` or `--output yaml` the report has these fields:

```json
{
  "passed": false,
  "passed_checks": 1,
  "failed_checks": 1,
  "skipped_checks": 0,
  "results": [
    {
      "check": "node-answers",
      "description": "...",
      "transport": "grpc",
      "status": "passed",
      "reason": ""
    }
  ]
}
```

`results` has one entry for each check on each transport, in the order in which
they ran. The example shows only the first.

## Add a check

A project that builds on the platform adds its own checks next to the
platform's. A check is a name, a description and a function on an SDK client:

```go
import (
	"context"
	"errors"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
)

func checkNode(ctx context.Context, opts ...platform.Option) (*provider.Report, error) {
	suite := provider.NewSuite()
	if err := suite.Add(provider.PlatformChecks()...); err != nil {
		return nil, err
	}
	err := suite.Add(provider.Check{
		Name:        "acme/has-a-version",
		Description: "the node states its software version",
		Run: func(ctx context.Context, node *provider.Node) (string, error) {
			version, err := node.Client.Daemon().GetVersion(ctx, &platformv1.GetVersionRequest{})
			if err != nil {
				return "", err
			}
			if version.GetVersion() == "" {
				return "", errors.New("the version is empty")
			}
			return version.GetVersion(), nil
		},
	})
	if err != nil {
		return nil, err
	}
	return suite.Run(ctx, provider.SDKTarget(platform.ProtocolGRPC, opts...)), nil
}
```

The rules for a check:

- It only reads.
- It returns a nil error when the check holds. The string is a note for the
  report and may be empty.
- It returns `provider.Skip` with a reason when it does not apply to the node.
  Never skip because the node did not answer.
- It ends when its context ends. The suite reports a check that panics or runs
  past `Suite.CheckTimeout` as failed, and runs the others.
- Its name is unique in the suite. Start it with the name of your project.

Pass more than one target to `Suite.Run` to ask the node on several transports
in one report. Import the SDK's package of each transport that you use.

## Tests

`test/integration/conformance` runs the suite against the platform's reference
node on every transport. See [the integration test guide](../test/integration.md).
