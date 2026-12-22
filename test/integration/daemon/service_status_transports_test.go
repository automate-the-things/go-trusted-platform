//go:build integration

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// daemonServiceNames are the names platformctl service status accepts, one
// per daemon ServiceType.
var daemonServiceNames = []string{"tpm", "sdn", "compute", "dns", "acme", "webservice", "attestation"}

// cliOverTransport returns a CLI adapter whose context dials platformd over
// transport at server with the harness mTLS files.
func cliOverTransport(t *testing.T, transport, server string) *CLIAdapter {
	t.Helper()
	cli := NewCLIAdapter()
	dir := t.TempDir()
	content := "current_context: integration-test\n" +
		"contexts:\n" +
		"  - name: integration-test\n" +
		"    type: remote\n" +
		"    remote:\n" +
		"      server: " + server + "\n" +
		"      protocol: " + transport + "\n" +
		"      ca_cert: " + os.Getenv(helpers.EnvCACert) + "\n" +
		"      client_cert: " + os.Getenv(helpers.EnvClientCert) + "\n" +
		"      client_key: " + os.Getenv(helpers.EnvClientKey) + "\n"
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s config: %v", transport, err)
	}
	cli.configPath = path
	return cli
}

// cliCommandOutput is what platformctl printed for a failed command, without
// the command line (which names the service whatever the daemon said).
func cliCommandOutput(err error) string {
	var failed ErrCLICommandFailed
	if errors.As(err, &failed) {
		return failed.Output
	}
	return ""
}

// TestServiceStatusOverEveryTransport is the acceptance test for #3381:
// `platformctl service status <type>` reports the named service over REST,
// gRPC, QUIC and MCP with the status the daemon holds for it. Before the
// fix, QUIC and MCP sent the ServiceType enum where the daemon reads a
// name, so no service came back.
func TestServiceStatusOverEveryTransport(t *testing.T) {
	ctx, cancel := DefaultTestContext()
	defer cancel()

	// The reference record, read over gRPC: a service the daemon runs in a
	// settled state, so every transport must report that same status.
	ref := NewGRPCAdapter()
	if err := ref.Setup(ctx); err != nil {
		t.Fatalf("gRPC setup: %v", err)
	}
	defer ref.Teardown()
	known, want := settledService(t, ctx, ref)

	for _, tr := range daemonTransports() {
		t.Run(tr.name, func(t *testing.T) {
			cli := cliOverTransport(t, tr.name, tr.server)

			got, err := cli.GetService(ctx, known)
			if err != nil {
				t.Fatalf("service status %s over %s: %v", known, tr.name, err)
			}
			if got.Name != known {
				t.Errorf("service status %s over %s named %q", known, tr.name, got.Name)
			}
			if got.Status != want {
				t.Errorf("service status %s over %s: status %q, want %q (gRPC reference)",
					known, tr.name, got.Status, want)
			}

			// A name no ServiceType carries is refused by platformctl
			// before any RPC: the refusal names it whatever the transport.
			assertRefusedNaming(t, ctx, cli, tr.name, "no-such-service")
		})
	}
}

// daemonTransports are the transports platformctl dials platformd over,
// with the harness endpoint of each.
func daemonTransports() []struct{ name, server string } {
	return []struct{ name, server string }{
		{"rest", envOr(EnvPlatformAPIEndpoint, DefaultPlatformAPIEndpoint)},
		{"grpc", envOr(EnvPlatformGRPCEndpoint, DefaultPlatformGRPCEndpoint)},
		{"quic", envOr(EnvPlatformQUICEndpoint, DefaultPlatformQUICEndpoint)},
		{"mcp", envOr(EnvPlatformMCPEndpoint, DefaultPlatformMCPEndpoint)},
	}
}

// registeredServices lists the services the daemon runs, over gRPC.
func registeredServices(t *testing.T, ctx context.Context, ref *GRPCAdapter) map[string]bool {
	t.Helper()
	listed, err := ref.ListServices(ctx)
	if err != nil {
		t.Fatalf("ListServices over gRPC: %v", err)
	}
	registered := map[string]bool{}
	for _, svc := range listed.Services {
		registered[svc.Name] = true
	}
	return registered
}

// settledService returns a service the daemon runs whose status, read over
// gRPC, is settled (running, stopped or error, not mid-transition), and that
// status.
func settledService(t *testing.T, ctx context.Context, ref *GRPCAdapter) (string, string) {
	t.Helper()
	registered := registeredServices(t, ctx, ref)
	for _, name := range daemonServiceNames {
		if !registered[name] {
			continue
		}
		info, err := ref.GetService(ctx, name)
		if err != nil {
			t.Fatalf("GetService(%s) over gRPC: %v", name, err)
		}
		switch info.Status {
		case ServiceStatusRunning, ServiceStatusStopped, ServiceStatusError:
			return name, info.Status
		}
	}
	t.Fatalf("the daemon runs none of %v in a settled state (registered %v)", daemonServiceNames, registered)
	return "", ""
}

// assertRefusedNaming asserts service status of name fails with output
// that names it.
func assertRefusedNaming(t *testing.T, ctx context.Context, cli *CLIAdapter, transport, name string) {
	t.Helper()
	output, err := cli.runCommand(ctx, "service", "status", name)
	if err == nil {
		var info cliServiceInfo
		_ = json.Unmarshal(output, &info)
		t.Fatalf("service status %s over %s succeeded (%+v), want a refusal", name, transport, info)
	}
	if out := cliCommandOutput(err); !strings.Contains(out, name) {
		t.Errorf("service status %s over %s refused without naming it: %v", name, transport, err)
	}
}

// envOr returns the environment variable's value, or def when it is unset.
func envOr(variable, def string) string {
	if v := os.Getenv(variable); v != "" {
		return v
	}
	return def
}
