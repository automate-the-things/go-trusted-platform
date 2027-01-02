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

package switchcmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/switchwire"
)

func TestNewCommand_HasExpectedSubcommands(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: cli.OutputFormatTable,
		}
	}

	cmd := NewCommand(getFlags)
	require.NotNil(t, cmd)
	assert.Equal(t, "switch", cmd.Use)

	subcommands := make(map[string]bool)
	for _, sub := range cmd.Commands() {
		subcommands[sub.Use] = true
	}

	assert.True(t, subcommands["list-ports"], "should have list-ports subcommand")
	assert.True(t, subcommands["port-status"], "should have port-status subcommand")
	assert.True(t, subcommands["set-vlan"], "should have set-vlan subcommand")
	assert.True(t, subcommands["enable-port"], "should have enable-port subcommand")
	assert.True(t, subcommands["disable-port"], "should have disable-port subcommand")
}

func TestNewSwitchClient_MissingServerURL(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "",
		switchName: "core-01",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	_, err := newSwitchClient(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrServerURLRequired{}, err)
}

func TestNewSwitchClient_Success(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	client, err := newSwitchClient(flags, getFlags)
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestRunListPorts_MissingSwitchName(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runListPorts(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrSwitchNameRequired{}, err)
}

func TestRunPortStatus_MissingSwitchName(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "",
		port:       "Eth1/3",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runPortStatus(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrSwitchNameRequired{}, err)
}

func TestRunPortStatus_MissingPort(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runPortStatus(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrPortNameRequired{}, err)
}

func TestRunSetVLAN_MissingSwitch(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "",
		port:       "Eth1/3",
		vlan:       100,
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runSetVLAN(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrSwitchNameRequired{}, err)
}

func TestRunSetVLAN_MissingPort(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "",
		vlan:       100,
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runSetVLAN(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrPortNameRequired{}, err)
}

func TestRunSetVLAN_MissingVLAN(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "Eth1/3",
		vlan:       0,
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runSetVLAN(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrVLANIDRequired{}, err)
}

func TestRunSetVLAN_InvalidVLAN(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "Eth1/3",
		vlan:       5000,
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runSetVLAN(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrInvalidVLANID{}, err)
}

func TestRunEnablePort_MissingSwitch(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "",
		port:       "Eth1/3",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runEnablePort(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrSwitchNameRequired{}, err)
}

func TestRunEnablePort_MissingPort(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runEnablePort(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrPortNameRequired{}, err)
}

func TestRunDisablePort_MissingSwitch(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "",
		port:       "Eth1/3",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runDisablePort(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrSwitchNameRequired{}, err)
}

func TestRunDisablePort_MissingPort(t *testing.T) {
	flags := &switchFlags{
		serverURL:  "https://example.com",
		switchName: "core-01",
		port:       "",
	}
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	err := runDisablePort(flags, getFlags)
	assert.Error(t, err)
	assert.IsType(t, ErrPortNameRequired{}, err)
}

func TestBuildHTTPClient_NilFlags(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return nil
	}

	client, err := buildHTTPClient(getFlags)
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestBuildHTTPClient_NoRemoteContext(t *testing.T) {
	getFlags := func() *cli.CommonFlags {
		return &cli.CommonFlags{}
	}

	client, err := buildHTTPClient(getFlags)
	require.NoError(t, err)
	assert.NotNil(t, client)
}

// recordedRequest is what the fake platformd saw for one call.
type recordedRequest struct {
	method string
	path   string
	body   string
}

// fakeSwitchAPI serves the platformd switch REST surface in memory. Every
// request is recorded; status is the HTTP status returned for every route.
type fakeSwitchAPI struct {
	status   int
	ports    []*switchwire.PortStatus
	requests []recordedRequest
}

func (f *fakeSwitchAPI) start(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		f.requests = append(f.requests, recordedRequest{method: r.Method, path: r.URL.EscapedPath(), body: string(body)})

		if f.status != http.StatusOK {
			http.Error(w, "switch unreachable", f.status)
			return
		}

		var payload interface{}
		switch r.URL.EscapedPath() {
		case "/api/v1/switches/core-01/ports":
			payload = f.ports
		case "/api/v1/switches/core-01/ports/Eth1%2F3":
			payload = f.ports[0]
		}
		assert.NoError(t, json.NewEncoder(w).Encode(restwire.WebServiceResponse{
			Code: http.StatusOK, Success: true, Payload: payload,
		}))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func samplePorts() []*switchwire.PortStatus {
	return []*switchwire.PortStatus{
		{
			Port: "Eth1/3", Mode: switchwire.PortModeTrunk, AccessVLAN: 1,
			TrunkVLANs: []uint16{10, 20}, NativeVLAN: 99,
			Enabled: true, LinkUp: false, Description: "uplink-a",
		},
		{Port: "Eth1/4", Mode: switchwire.PortModeAccess, AccessVLAN: 200, Enabled: false, LinkUp: true},
	}
}

func flagsFor(format cli.OutputFormat) func() *cli.CommonFlags {
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{OutputFormat: format, NoColor: true}
	}
}

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what
// fn wrote alongside fn's error.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)

	orig := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		out, readErr := io.ReadAll(r)
		assert.NoError(t, readErr)
		done <- out
	}()

	runErr := fn()
	os.Stdout = orig
	require.NoError(t, w.Close())
	out := <-done
	require.NoError(t, r.Close())
	return string(out), runErr
}

// writeCertPair writes a self-signed ECDSA certificate and its key as PEM
// files in a per-test temporary directory.
func writeCertPair(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "switch-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

// remoteFlags returns CommonFlags whose context carries the given remote.
func remoteFlags(remote *cli.RemoteContext) func() *cli.CommonFlags {
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{GetContext: func() (*cli.Context, error) {
			return &cli.Context{Remote: remote}, nil
		}}
	}
}

// commandRunners lists every switch command that talks to platformd.
func commandRunners() map[string]func(*switchFlags, func() *cli.CommonFlags) error {
	runners := map[string]func(*switchFlags, func() *cli.CommonFlags) error{
		"list-ports":  runListPorts,
		"port-status": runPortStatus,
	}
	for _, a := range portActions() {
		runners[a.operation] = a.run
	}
	return runners
}

func TestCommands_ServerErrorIsOperationFailed(t *testing.T) {
	for operation, run := range commandRunners() {
		t.Run(operation, func(t *testing.T) {
			api := &fakeSwitchAPI{status: http.StatusInternalServerError, ports: samplePorts()}
			srv := api.start(t)

			out, err := captureStdout(t, func() error { return run(actionFlags(srv.URL), flagsFor(cli.OutputFormatTable)) })
			var opErr ErrOperationFailed
			require.True(t, errors.As(err, &opErr), "got %T: %v", err, err)
			assert.Equal(t, operation, opErr.Operation)
			assert.Error(t, opErr.Cause)
			assert.Empty(t, out)
		})
	}
}

func TestCommands_BadTLSContextIsClientCreateFailed(t *testing.T) {
	bad := remoteFlags(&cli.RemoteContext{CACert: filepath.Join(t.TempDir(), "missing.pem")})
	for operation, run := range commandRunners() {
		t.Run(operation, func(t *testing.T) {
			err := run(actionFlags("https://platform.invalid"), bad)
			var createErr ErrClientCreateFailed
			require.True(t, errors.As(err, &createErr), "got %T: %v", err, err)
			var tlsErr ErrTLSConfigFailed
			assert.True(t, errors.As(createErr.Cause, &tlsErr))
		})
	}
}

func TestBuildClientTLSConfig(t *testing.T) {
	certPath, keyPath := writeCertPair(t)
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	require.NoError(t, os.WriteFile(garbage, []byte("not a certificate"), 0o600))
	missing := filepath.Join(t.TempDir(), "missing.pem")

	tests := []struct {
		name      string
		remote    *cli.RemoteContext
		wantNil   bool
		wantRoots bool
		wantCerts int
		wantErr   func(t *testing.T, err error)
	}{
		{name: "no material yields no config", remote: &cli.RemoteContext{}, wantNil: true},
		{name: "CA only sets roots", remote: &cli.RemoteContext{CACert: certPath}, wantRoots: true},
		{name: "mTLS sets roots and client cert", remote: &cli.RemoteContext{CACert: certPath, ClientCert: certPath, ClientKey: keyPath}, wantRoots: true, wantCerts: 1},
		{name: "client cert without key is ignored", remote: &cli.RemoteContext{ClientCert: certPath}},
		{name: "missing CA file", remote: &cli.RemoteContext{CACert: missing}, wantErr: func(t *testing.T, err error) {
			assert.True(t, errors.Is(err, os.ErrNotExist))
		}},
		{name: "CA file without PEM", remote: &cli.RemoteContext{CACert: garbage}, wantErr: func(t *testing.T, err error) {
			assert.IsType(t, ErrTLSConfigFailed{}, err)
		}},
		{name: "unreadable client key pair", remote: &cli.RemoteContext{ClientCert: certPath, ClientKey: missing}, wantErr: func(t *testing.T, err error) {
			assert.True(t, errors.Is(err, os.ErrNotExist))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := buildClientTLSConfig(tt.remote)
			if tt.wantErr != nil {
				require.Error(t, err)
				assert.Nil(t, cfg)
				tt.wantErr(t, err)
				return
			}
			require.NoError(t, err)
			if tt.wantNil {
				assert.Nil(t, cfg)
				return
			}
			require.NotNil(t, cfg)
			assert.Equal(t, uint16(0x0304), cfg.MinVersion)
			assert.Equal(t, tt.wantRoots, cfg.RootCAs != nil)
			assert.Len(t, cfg.Certificates, tt.wantCerts)
		})
	}
}

// errContextUnavailable is returned by a GetContext that cannot load one.
type errContextUnavailable struct{}

func (errContextUnavailable) Error() string { return "context unavailable" }

func TestBuildHTTPClient_ContextSources(t *testing.T) {
	certPath, _ := writeCertPair(t)

	tests := []struct {
		name          string
		getFlags      func() *cli.CommonFlags
		wantTransport bool
	}{
		{"context error falls back to default", func() *cli.CommonFlags {
			return &cli.CommonFlags{GetContext: func() (*cli.Context, error) { return nil, errContextUnavailable{} }}
		}, false},
		{"local context uses default", remoteFlags(nil), false},
		{"remote without TLS material uses default", remoteFlags(&cli.RemoteContext{}), false},
		{"remote CA builds a TLS transport", remoteFlags(&cli.RemoteContext{CACert: certPath}), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := buildHTTPClient(tt.getFlags)
			require.NoError(t, err)
			require.NotNil(t, client)
			if !tt.wantTransport {
				assert.Nil(t, client.Transport)
				return
			}
			transport, ok := client.Transport.(*http.Transport)
			require.True(t, ok)
			require.NotNil(t, transport.TLSClientConfig)
			assert.NotNil(t, transport.TLSClientConfig.RootCAs)
		})
	}
}

func TestBuildHTTPClient_BadRemoteIsTLSConfigFailed(t *testing.T) {
	client, err := buildHTTPClient(remoteFlags(&cli.RemoteContext{CACert: filepath.Join(t.TempDir(), "missing.pem")}))
	assert.Nil(t, client)
	var tlsErr ErrTLSConfigFailed
	require.True(t, errors.As(err, &tlsErr))
	assert.True(t, errors.Is(tlsErr.Cause, os.ErrNotExist))
}
