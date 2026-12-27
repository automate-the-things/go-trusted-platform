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

// Package conformance runs the provider suite of the SDK
// (sdk/go/conformance/provider) against the harness's platformd, which is the
// reference node.
package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/conformance/provider"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	_ "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

const (
	envPlatformctlBinary = "PLATFORMCTL_BINARY"
	runTimeout           = 5 * time.Minute
)

// referenceNode is the harness's platformd over gRPC with the harness's admin
// certificate.
func referenceNode(t *testing.T) provider.Target {
	t.Helper()
	endpoint, err := helpers.RequireEndpoint(helpers.EnvGRPCEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	return provider.SDKTarget(platform.ProtocolGRPC,
		platform.WithGRPCAddr(endpoint), platform.WithTLSConfig(helpers.TLSConfigOrInsecure()))
}

func runSuite(t *testing.T, target provider.Target) *provider.Report {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	suite := provider.NewSuite()
	if err := suite.Add(provider.PlatformChecks()...); err != nil {
		t.Fatal(err)
	}
	return suite.Run(ctx, target)
}

// requirePass fails the test with each check that failed.
func requirePass(t *testing.T, report *provider.Report) {
	t.Helper()
	for _, result := range report.Results {
		switch result.Status {
		case provider.StatusFailed:
			t.Errorf("%s over %s: %s", result.Check, result.Transport, result.Reason)
		case provider.StatusSkipped:
			t.Logf("%s over %s was skipped: %s", result.Check, result.Transport, result.Reason)
		}
	}
	if !report.Passed || len(report.Results) != len(provider.PlatformChecks()) {
		t.Errorf("Passed = %t with %d results, want a pass with %d",
			report.Passed, len(report.Results), len(provider.PlatformChecks()))
	}
}

func TestProviderSuite_PassesOnReferenceNode(t *testing.T) {
	requirePass(t, runSuite(t, referenceNode(t)))
}

// TestProviderSuite_EveryTransport runs platformctl conformance provider as an
// operator does, over each transport of the reference node.
func TestProviderSuite_EveryTransport(t *testing.T) {
	remote := map[string]string{
		"grpc": helpers.EnvGRPCEndpoint,
		"rest": helpers.EnvAPIEndpoint,
		"quic": helpers.EnvQUICEndpoint,
		"mcp":  helpers.EnvMCPEndpoint,
	}
	for transport, variable := range remote {
		t.Run(transport, func(t *testing.T) {
			endpoint, err := helpers.RequireEndpoint(variable)
			if err != nil {
				t.Fatal(err)
			}
			requireCommandPasses(t, transport, remoteConfig(t, transport, endpoint))
		})
	}
	t.Run("unix", func(t *testing.T) {
		config, err := helpers.WriteLocalCLIConfig(t.TempDir(), helpers.GetSocketPath(), "")
		if err != nil {
			t.Fatal(err)
		}
		requireCommandPasses(t, "unix", config)
	})
}

// remoteConfig writes a platformctl configuration whose context dials the node
// with the harness's certificates.
func remoteConfig(t *testing.T, transport, endpoint string) string {
	t.Helper()
	// JSON is YAML, and it quotes each value.
	content, err := json.Marshal(map[string]any{
		"current_context": helpers.CLIContextName,
		"contexts": []any{map[string]any{
			"name": helpers.CLIContextName,
			"type": "remote",
			"remote": map[string]string{
				"server":      endpoint,
				"protocol":    transport,
				"ca_cert":     os.Getenv(helpers.EnvCACert),
				"client_cert": os.Getenv(helpers.EnvClientCert),
				"client_key":  os.Getenv(helpers.EnvClientKey),
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func requireCommandPasses(t *testing.T, transport, config string) {
	t.Helper()
	binary := os.Getenv(envPlatformctlBinary)
	if binary == "" {
		binary = "platformctl"
	}
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, binary, "--config", config, "--context", helpers.CLIContextName,
		"--output", "json", "conformance", "provider").Output()
	var report provider.Report
	if err := json.Unmarshal(out, &report); err != nil {
		var exit *exec.ExitError
		if errors.As(runErr, &exit) {
			t.Logf("stderr: %s", exit.Stderr)
		}
		t.Fatalf("platformctl printed no report (%v): %v\n%s", runErr, err, out)
	}
	requirePass(t, &report)
	if runErr != nil {
		t.Errorf("platformctl: %v", runErr)
	}
	for _, result := range report.Results {
		if result.Transport != transport {
			t.Fatalf("%s was asked over %s, want %s", result.Check, result.Transport, transport)
		}
	}
}

// TestProviderSuite_NamesWhatFailed asks the reference node through a client
// that changes one answer, and wants exactly the check of that answer to fail.
func TestProviderSuite_NamesWhatFailed(t *testing.T) {
	tests := map[string]struct {
		change func(platform.Client) platform.Client
		want   string
	}{
		"another contract number": {
			change: func(c platform.Client) platform.Client { return otherNumber{c} },
			want:   provider.CheckContractNumber,
		},
		"a hosting service missing": {
			change: func(c platform.Client) platform.Client { return withoutCA{c} },
			want:   "service/CAService",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			target := referenceNode(t)
			open := target.Open
			target.Open = func(ctx context.Context) (*provider.Node, error) {
				node, err := open(ctx)
				if err != nil {
					return nil, err
				}
				node.Client = tt.change(node.Client)
				return node, nil
			}
			report := runSuite(t, target)
			var failed []string
			for _, result := range report.Results {
				if result.Status == provider.StatusFailed {
					failed = append(failed, result.Check)
					t.Logf("%s: %s", result.Check, result.Reason)
				}
			}
			if report.Passed || len(failed) != 1 || failed[0] != tt.want {
				t.Errorf("Passed = %t, failed = %v, want only %s", report.Passed, failed, tt.want)
			}
		})
	}
}

// otherNumber is a node of another contract number.
type otherNumber struct{ platform.Client }

func (c otherNumber) Daemon() platformv1.PlatformDaemonClient {
	return otherNumberDaemon{c.Client.Daemon()}
}

type otherNumberDaemon struct {
	platformv1.PlatformDaemonClient
}

func (d otherNumberDaemon) GetVersion(ctx context.Context, in *platformv1.GetVersionRequest, opts ...grpc.CallOption) (*platformv1.GetVersionResponse, error) {
	version, err := d.PlatformDaemonClient.GetVersion(ctx, in, opts...)
	if err != nil {
		return nil, err
	}
	version.WireVersion = provider.WireVersion + 1
	return version, nil
}

// withoutCA is a node that says its certificate authority is not configured.
type withoutCA struct{ platform.Client }

func (c withoutCA) CA() platformv1.CAServiceClient { return missingCA{c.Client.CA()} }

type missingCA struct{ platformv1.CAServiceClient }

func (missingCA) GetCAInfo(context.Context, *platformv1.GetCAInfoRequest, ...grpc.CallOption) (*platformv1.GetCAInfoResponse, error) {
	st, err := status.New(codes.Unavailable, "ca is not configured on this node").WithDetails(&errdetails.ErrorInfo{
		Reason:   "SERVICE_NOT_CONFIGURED",
		Domain:   "go-trusted-platform",
		Metadata: map[string]string{"service": "ca"},
	})
	if err != nil {
		return nil, err
	}
	return nil, st.Err()
}
