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

//go:build integration

package ca

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	casvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/ca"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// TestCreateTestConfigPointsQuicBaaSAtPlatformd pins the context the CA
// suite's platformctl runs under: the quicbaas client the kms verbs open
// must dial platformd's gRPC listener, which serves quicbaas.kms.v1, over
// the harness TLS, and not the /run/quicbaas.sock default nothing in the
// devcontainer serves.
func TestCreateTestConfigPointsQuicBaaSAtPlatformd(t *testing.T) {
	t.Setenv(helpers.EnvCACert, "/certs/ca.crt")
	adapter := &CLIAdapter{socketPath: "/run/platformd-it.sock", grpcEndpoint: "127.0.0.1:10443"}
	require.NoError(t, adapter.createTestConfig())
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(adapter.configDir)) })

	config, err := cli.LoadConfig(adapter.configPath)
	require.NoError(t, err)
	context, err := config.GetContext(helpers.CLIContextName)
	require.NoError(t, err)

	require.Equal(t, adapter.socketPath, context.Local.SocketPath)
	require.Equal(t, adapter.grpcEndpoint, context.ResolveQuicBaaSAddr())
	require.NotEqual(t, cli.DefaultQuicBaaSSocketPath, context.ResolveQuicBaaSAddr())
	require.Equal(t, "grpc", context.ResolveQuicBaaSTransport())
	require.Equal(t, "/certs/ca.crt", context.Local.QuicBaaSCACert)
}

// TestCreateTestConfigReportsUnwritableTempDir checks a temp directory that
// cannot be created fails with the typed error and leaves no config path.
func TestCreateTestConfigReportsUnwritableTempDir(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	adapter := &CLIAdapter{socketPath: "/run/platformd-it.sock", grpcEndpoint: "127.0.0.1:10443"}

	err := adapter.createTestConfig()

	var target ErrCLIConfigCreationFailed
	require.ErrorAs(t, err, &target)
	require.Empty(t, adapter.configPath)
}

// notCLIObjects are outputs no lifecycle command may be reported successful on.
var notCLIObjects = map[string]string{
	"text":  "CA certificates installed successfully\n",
	"empty": "",
	"null":  "null\n",
	"array": "[]",
}

// requireRefusesNonObjects checks parse returns the typed error naming method
// for every output that is not a JSON object.
func requireRefusesNonObjects[T any](t *testing.T, method string, parse func([]byte) (*T, error)) {
	t.Helper()
	for name, output := range notCLIObjects {
		t.Run(name, func(t *testing.T) {
			result, err := parse([]byte(output))
			var target ErrCallFailed
			require.ErrorAs(t, err, &target)
			require.Equal(t, method, target.Method)
			require.Nil(t, result)
		})
	}
}

// printedJSON is what platformctl prints for v with --output json.
func printedJSON(t *testing.T, v any) []byte {
	t.Helper()
	output, err := json.Marshal(v)
	require.NoError(t, err)
	return output
}

// TestParseCLIInitResult checks 'ca init' output is decoded, not assumed.
func TestParseCLIInitResult(t *testing.T) {
	for _, initialised := range []bool{true, false} {
		result, err := parseCLIInitResult(printedJSON(t, &casvc.CAInfo{CommonName: "root", IsInitialized: initialised}))
		require.NoError(t, err)
		require.Equal(t, &InitResult{Success: true, IsInitialized: initialised}, result)
	}
	requireRefusesNonObjects(t, "ca init", parseCLIInitResult)
}

// TestParseCLIInstallResult checks the count, path and message come from the
// command's output.
func TestParseCLIInstallResult(t *testing.T) {
	result, err := parseCLIInstallResult(printedJSON(t, &casvc.InstallResult{
		CertificatesInstalled: 2, InstallPath: "/trust/ca.crt", Message: "installed",
	}))
	require.NoError(t, err)
	require.Equal(t, &InstallCACertificatesResult{
		Success: true, CertificatesInstalled: 2, InstallPath: "/trust/ca.crt", Message: "installed",
	}, result)
	requireRefusesNonObjects(t, "ca install-ca-certificates", parseCLIInstallResult)
}

// TestParseCLIUninstallResult checks the count and message come from the
// command's output.
func TestParseCLIUninstallResult(t *testing.T) {
	result, err := parseCLIUninstallResult(printedJSON(t, &casvc.UninstallResult{
		CertificatesRemoved: 2, Message: "removed",
	}))
	require.NoError(t, err)
	require.Equal(t, &UninstallCACertificatesResult{Success: true, CertificatesRemoved: 2, Message: "removed"}, result)
	requireRefusesNonObjects(t, "ca uninstall-ca-certificates", parseCLIUninstallResult)
}
