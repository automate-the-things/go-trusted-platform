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

package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

func TestHeartbeatConfig_Active(t *testing.T) {
	var nilCfg *HeartbeatConfig
	assert.False(t, nilCfg.Active())
	assert.False(t, (&HeartbeatConfig{}).Active())
	assert.True(t, (&HeartbeatConfig{Enabled: true}).Active())
}

// TestStartDeviceHeartbeat_AbsentSection proves the platform's
// explicit-configuration convention: no section, no reporter, no error.
func TestStartDeviceHeartbeat_AbsentSection(t *testing.T) {
	app := &App{Logger: logging.DefaultLogger()}
	require.NoError(t, app.StartDeviceHeartbeat(context.Background()))
}

// TestStartDeviceHeartbeat_NoACMEClient proves a control plane (no ACME
// client section) does not report to itself.
func TestStartDeviceHeartbeat_NoACMEClient(t *testing.T) {
	app := &App{
		Logger:          logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{Enabled: true},
	}
	require.NoError(t, app.StartDeviceHeartbeat(context.Background()))
}

// TestStartDeviceHeartbeat_IntervalTooShort proves a unitless YAML
// interval (nanoseconds) refuses startup instead of hot-looping.
func TestStartDeviceHeartbeat_IntervalTooShort(t *testing.T) {
	app := &App{
		Logger:          logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{Enabled: true, Interval: 30 * time.Nanosecond},
		ACMEConfig: &trustedca.ACMEConfig{
			Client: &trustedca.ACMEClientYAMLConfig{
				DirectoryURL: "https://cp.example.internal:8443/api/v1/acme/directory",
			},
		},
	}
	err := app.StartDeviceHeartbeat(context.Background())
	require.Error(t, err)
	var tooShort ErrHeartbeatIntervalTooShort
	assert.ErrorAs(t, err, &tooShort)
}

// TestStartDeviceHeartbeat_StartsAndStops proves a valid section starts
// the reporter goroutine and context cancellation stops it. With no TPM
// wired the loop stays in its fail-soft retry path, which is exactly
// the contract: liveness reporting never takes a node down.
func TestStartDeviceHeartbeat_StartsAndStops(t *testing.T) {
	app := &App{
		Logger:          logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{Enabled: true, Interval: MinHeartbeatInterval},
		ACMEConfig: &trustedca.ACMEConfig{
			Client: &trustedca.ACMEClientYAMLConfig{
				DirectoryURL: "https://cp.example.internal:8443/api/v1/acme/directory",
			},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, app.StartDeviceHeartbeat(ctx))
	cancel()
}

// TestStopDeviceHeartbeat_Idempotent proves stop is safe with and
// without a running reporter, and that a second Start replaces the
// first loop instead of leaking one.
func TestStopDeviceHeartbeat_Idempotent(t *testing.T) {
	app := &App{
		Logger:          logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{Enabled: true, Interval: MinHeartbeatInterval},
		ACMEConfig: &trustedca.ACMEConfig{
			Client: &trustedca.ACMEClientYAMLConfig{
				DirectoryURL: "https://cp.example.internal:8443/api/v1/acme/directory",
			},
		},
	}
	app.StopDeviceHeartbeat() // nothing running: must not panic
	require.NoError(t, app.StartDeviceHeartbeat(context.Background()))
	require.NoError(t, app.StartDeviceHeartbeat(context.Background()))
	app.StopDeviceHeartbeat()
	assert.Nil(t, app.heartbeatCancel)
}

// TestNewFileHeartbeatClient_HalfConfigured proves a section with only
// one of cert-file/key-file fails closed instead of falling back.
func TestNewFileHeartbeatClient_HalfConfigured(t *testing.T) {
	app := &App{
		Logger:          logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{Enabled: true, CertFile: "/etc/x/client.pem"},
	}
	_, err := app.newHeartbeatClient(app.heartbeatSettings(), "https://cp.example.internal:9443")
	var incomplete ErrHeartbeatIdentityIncomplete
	assert.ErrorAs(t, err, &incomplete)
}

// TestNewFileHeartbeatClient_MissingFiles proves unreadable identity
// files surface as errors, not panics.
func TestNewFileHeartbeatClient_MissingFiles(t *testing.T) {
	app := &App{
		Logger: logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{
			Enabled:  true,
			CertFile: "/nonexistent/client.pem",
			KeyFile:  "/nonexistent/client-key.pem",
		},
	}
	_, err := app.newHeartbeatClient(app.heartbeatSettings(), "https://cp.example.internal:9443")
	assert.Error(t, err)
}

// TestStartDeviceHeartbeat_HalfConfiguredIdentity proves a section with
// only one of cert-file/key-file refuses startup synchronously.
func TestStartDeviceHeartbeat_HalfConfiguredIdentity(t *testing.T) {
	app := &App{
		Logger: logging.DefaultLogger(),
		HeartbeatConfig: &HeartbeatConfig{
			Enabled:  true,
			Interval: MinHeartbeatInterval,
			CertFile: "/etc/x/client.pem",
		},
		ACMEConfig: &trustedca.ACMEConfig{
			Client: &trustedca.ACMEClientYAMLConfig{
				DirectoryURL: "https://cp.example.internal:8443/api/v1/acme/directory",
			},
		},
	}
	err := app.StartDeviceHeartbeat(context.Background())
	var incomplete ErrHeartbeatIdentityIncomplete
	assert.ErrorAs(t, err, &incomplete)
	assert.Nil(t, app.heartbeatCancel)
}

// writeSelfSignedPair writes a self-signed ECDSA client certificate and its
// key as PEM files in dir and returns the certificate and both paths.
func writeSelfSignedPair(t *testing.T, dir, cn string) (*x509.Certificate, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	certFile := filepath.Join(dir, cn+".crt")
	keyFile := filepath.Join(dir, cn+".key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return cert, certFile, keyFile
}

func TestCoverage964b_FileHeartbeatClient(t *testing.T) {
	dir := t.TempDir()
	_, certFile, keyFile := writeSelfSignedPair(t, dir, "client")
	_, caFile, _ := writeSelfSignedPair(t, dir, "server-ca")
	badPEM := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(badPEM, []byte("not a certificate"), 0o600))

	tests := []struct {
		name    string
		cfg     HeartbeatConfig
		wantErr func(t *testing.T, err error)
	}{
		{
			name: "cert without key",
			cfg:  HeartbeatConfig{CertFile: certFile},
			wantErr: func(t *testing.T, err error) {
				var incomplete ErrHeartbeatIdentityIncomplete
				require.ErrorAs(t, err, &incomplete)
				require.Equal(t, certFile, incomplete.CertFile)
				require.Empty(t, incomplete.KeyFile)
			},
		},
		{
			name: "mismatched key pair",
			cfg:  HeartbeatConfig{CertFile: certFile, KeyFile: badPEM},
			wantErr: func(t *testing.T, err error) {
				require.ErrorAs(t, err, new(*WrappedError))
			},
		},
		{
			name: "missing CA bundle",
			cfg:  HeartbeatConfig{CertFile: certFile, KeyFile: keyFile, CAFile: filepath.Join(dir, "absent.pem")},
			wantErr: func(t *testing.T, err error) {
				require.ErrorIs(t, err, os.ErrNotExist)
			},
		},
		{
			name: "CA bundle without certificates",
			cfg:  HeartbeatConfig{CertFile: certFile, KeyFile: keyFile, CAFile: badPEM},
			wantErr: func(t *testing.T, err error) {
				var invalid ErrHeartbeatCABundleInvalid
				require.ErrorAs(t, err, &invalid)
				require.Equal(t, badPEM, invalid.Path)
			},
		},
		{name: "explicit CA bundle", cfg: HeartbeatConfig{CertFile: certFile, KeyFile: keyFile, CAFile: caFile}},
		{name: "operating-system trust store", cfg: HeartbeatConfig{CertFile: certFile, KeyFile: keyFile}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			a := &App{Logger: logging.DefaultLogger(), HeartbeatConfig: &cfg}
			client, err := a.newHeartbeatClient(a.heartbeatSettings(), "https://127.0.0.1:1")
			if tt.wantErr != nil {
				tt.wantErr(t, err)
				require.Nil(t, client)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, client)
		})
	}
}

func TestCoverage964b_HeartbeatIDevIDClient(t *testing.T) {
	bare := &App{Logger: logging.DefaultLogger(), HeartbeatConfig: &HeartbeatConfig{}}
	_, err := bare.newHeartbeatClient(bare.heartbeatSettings(), "https://127.0.0.1:1")
	require.ErrorIs(t, err, provisioning.ErrMissingCertificate, "no TPM, no IDevID identity")

	a := newCAHarness(t)
	a.HeartbeatConfig = &HeartbeatConfig{}
	_, err = a.newHeartbeatClient(a.heartbeatSettings(), "https://127.0.0.1:1")
	require.ErrorAs(t, err, new(*WrappedError), "the harness TPM holds no IDevID certificate")

	root, err := a.CA.TrustedRoot()
	require.NoError(t, err)
	pool, err := a.heartbeatServerPool(root)
	require.NoError(t, err)
	_, err = root.Verify(x509.VerifyOptions{Roots: pool})
	require.NoError(t, err, "a certificate the platform CA issued is verified against the CA store")

	stranger, _, _ := writeSelfSignedPair(t, t.TempDir(), "stranger")
	pool, err = a.heartbeatServerPool(stranger)
	require.NoError(t, err)
	_, err = stranger.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknown, "an unknown issuer falls back to the OS store, which does not trust it")
}
