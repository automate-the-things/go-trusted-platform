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

package bootstrap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeAdminBundleFile writes one PEM file of an admin bundle.
func writeAdminBundleFile(t *testing.T, dir, name, blockType string, der []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name),
		pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600))
}

func adminKeyDER(t *testing.T, certificate *tls.Certificate) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(certificate.PrivateKey)
	require.NoError(t, err)
	return der
}

// The seed phase presents the bundle in admin_bundle_dir to the control
// plane.
func TestSeedTemplatesWithSeeder_PresentsTheAdminBundle(t *testing.T) {
	client, clientCAs := newSeederClientCertificate(t)
	pki := newTestCPPKI(t)
	routes, templates, _ := newSeederContractRouter(t)
	presented := 0
	server := startTestCPServerHandler(t, pki, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := r.TLS.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: clientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		presented++
		routes.ServeHTTP(w, r)
	}))
	server.TLS.ClientAuth = tls.RequestClientCert

	o := newTrustTestOrchestrator()
	o.config.Templates = map[string]string{RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml")}
	pointControlPlaneAt(t, o, server)
	pool := x509.NewCertPool()
	pool.AddCert(pki.caCert)
	o.storeControlPlaneCAPool(pool)

	o.config.AdminBundleDir = t.TempDir()
	writeAdminBundleFile(t, o.config.AdminBundleDir, adminCertFile, "CERTIFICATE", client.Certificate[0])
	writeAdminBundleFile(t, o.config.AdminBundleDir, adminKeyFile, "PRIVATE KEY", adminKeyDER(t, client))

	_, err := o.seedTemplatesWithSeeder(context.Background())
	require.NoError(t, err)
	assert.Positive(t, presented)
	count, err := templates.Count(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

// A key that arrives after the wait began is taken at the next look.
func TestAdminCertificate_WaitsForTheKey(t *testing.T) {
	client, _ := newSeederClientCertificate(t)
	o := newTrustTestOrchestrator()
	o.config.AdminBundleDir = t.TempDir()
	writeAdminBundleFile(t, o.config.AdminBundleDir, adminCertFile, "CERTIFICATE", client.Certificate[0])

	tick := make(chan time.Time)
	o.pollTicker = func(time.Duration) (<-chan time.Time, func()) { return tick, func() {} }
	type answer struct {
		certificate *tls.Certificate
		err         error
	}
	answers := make(chan answer, 1)
	go func() {
		certificate, err := o.adminCertificate(context.Background())
		answers <- answer{certificate, err}
	}()

	// The unbuffered send is taken only by a wait that is still running.
	select {
	case tick <- time.Time{}:
	case early := <-answers:
		t.Fatalf("the wait ended without the key: %v", early.err)
	}
	// Moved into place whole: the wait may look at any moment.
	writeAdminBundleFile(t, o.config.AdminBundleDir, "copied.key", "PRIVATE KEY", adminKeyDER(t, client))
	require.NoError(t, os.Rename(filepath.Join(o.config.AdminBundleDir, "copied.key"),
		filepath.Join(o.config.AdminBundleDir, adminKeyFile)))
	select {
	case tick <- time.Time{}:
		got := <-answers
		require.NoError(t, got.err)
		assert.Equal(t, client.Certificate[0], got.certificate.Certificate[0])
	case got := <-answers:
		require.NoError(t, got.err)
		assert.Equal(t, client.Certificate[0], got.certificate.Certificate[0])
	}
}

// A bundle that is there and cannot be used ends the phase at once; one that
// never comes ends it with the wait.
func TestAdminCertificate_ReportsAnUnusableBundle(t *testing.T) {
	client, _ := newSeederClientCertificate(t)
	o := newTrustTestOrchestrator()
	o.config.AdminBundleDir = t.TempDir()
	o.pollTicker = newFakeHealthTicker(0).New

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := o.adminCertificate(ended)
	assert.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, err, os.ErrNotExist)

	writeAdminBundleFile(t, o.config.AdminBundleDir, adminCertFile, "CERTIFICATE", client.Certificate[0])
	writeAdminBundleFile(t, o.config.AdminBundleDir, adminKeyFile, "PRIVATE KEY", []byte("not a key"))
	_, err = o.adminCertificate(context.Background())
	var unreadable ErrAdminBundleUnreadable
	require.True(t, errors.As(err, &unreadable), "%v", err)
	assert.Equal(t, filepath.Join(o.config.AdminBundleDir, adminKeyFile), unreadable.Path)
}

// admin_bundle_dir belongs to the configuration like backups_dir, and has no
// default.
func TestLoadBootstrapConfig_AdminBundleDirBelongsToTheConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bootstrap.yaml")
	for line, want := range map[string]string{
		"":                                  "",
		"admin_bundle_dir: admin\n":         filepath.Join(dir, "admin"),
		"admin_bundle_dir: /srv/tp-admin\n": "/srv/tp-admin",
	} {
		require.NoError(t, os.WriteFile(path, []byte(line+`deployer:
  host: deploy.example.com
environment:
  id: 4
platform:
  domain: example.com
nodes:
  - hostname: cp1
    role: control-plane
    macs: ["aa:bb:cc:dd:ee:01"]
`), 0o600))
		cfg, err := LoadBootstrapConfig(path)
		require.NoError(t, err)
		assert.Equal(t, want, cfg.AdminBundleDir, line)
	}
}
