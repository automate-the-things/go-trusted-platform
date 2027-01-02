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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

// =============================================================================
// Shared test doubles (used by both migration_tls_test and
// migration_coordinator_test)
// =============================================================================

// fakeCAIssuer is a minimal migrationCertIssuer that returns real, verifiable
// self-signed PEM material so tls.X509KeyPair and CertPool.AppendCertsFromPEM
// succeed without standing up a real platform CA.
type fakeCAIssuer struct {
	issueErr  error
	bundleErr error
	lastReq   *quicbaasca.CACertificateRequest
}

func (f *fakeCAIssuer) IssueCertificate(_ context.Context, req *quicbaasca.CACertificateRequest) (*quicbaasca.IssuedCertificate, error) {
	f.lastReq = req
	if f.issueErr != nil {
		return nil, f.issueErr
	}
	certPEM, keyPEM := generateSelfSigned(req.Subject.CommonName)
	return &quicbaasca.IssuedCertificate{
		CertificatePEM:   certPEM,
		PrivateKeyPEM:    keyPEM,
		CACertificatePEM: certPEM, // self-signed: the leaf is its own trust anchor
	}, nil
}

func (f *fakeCAIssuer) CABundle() ([]byte, error) {
	if f.bundleErr != nil {
		return nil, f.bundleErr
	}
	certPEM, _ := generateSelfSigned("test-ca")
	return certPEM, nil
}

// generateSelfSigned returns a PEM cert + PKCS#8 key for the given common name.
func generateSelfSigned(cn string) (certPEM, keyPEM []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{cn},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

// fakeMigrationSession records ObjectAdd and no-ops the rest of the
// compute.MigrationSession contract.
type fakeMigrationSession struct {
	objectType string
	objectID   string
	objectDir  string
	objectEP   string
	verifyPeer bool
	addErr     error
}

func (f *fakeMigrationSession) Pause(context.Context) error  { return nil }
func (f *fakeMigrationSession) Resume(context.Context) error { return nil }
func (f *fakeMigrationSession) ObjectAdd(_ context.Context, qomType, id string, props map[string]interface{}) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.objectType = qomType
	f.objectID = id
	if v, ok := props["dir"].(string); ok {
		f.objectDir = v
	}
	if v, ok := props["endpoint"].(string); ok {
		f.objectEP = v
	}
	if v, ok := props["verify-peer"].(bool); ok {
		f.verifyPeer = v
	}
	return nil
}
func (f *fakeMigrationSession) SetParameters(context.Context, *qemu.MigrationParams) error {
	return nil
}
func (f *fakeMigrationSession) SetCapabilities(context.Context, []string) error { return nil }
func (f *fakeMigrationSession) Migrate(context.Context, string) error           { return nil }
func (f *fakeMigrationSession) Status(context.Context) (*qemu.MigrationStatus, error) {
	return &qemu.MigrationStatus{}, nil
}
func (f *fakeMigrationSession) Cancel(context.Context) error { return nil }
func (f *fakeMigrationSession) Quit(context.Context) error   { return nil }

// =============================================================================
// caMigrationTLS tests
// =============================================================================

func TestNewCAMigrationTLS_NilCA(t *testing.T) {
	require.Nil(t, newCAMigrationTLS(nil, "", nil))
}

func TestCAMigrationTLS_EnsureTLSCreds(t *testing.T) {
	ca := &fakeCAIssuer{}
	prov := newCAMigrationTLS(ca, t.TempDir(), logging.DefaultLogger())
	require.NotNil(t, prov)

	sess := &fakeMigrationSession{}
	credsID, err := prov.EnsureTLSCreds(context.Background(), sess, &compute.IncomingEndpoint{TLSHostname: "dest.example"})
	require.NoError(t, err)
	assert.Contains(t, credsID, "migtls-client-")

	// The client credential object is installed on the source session,
	// under the ID handed back for the migrate call to reference.
	assert.Equal(t, "tls-creds-x509", sess.objectType)
	assert.Equal(t, credsID, sess.objectID)
	assert.Equal(t, "client", sess.objectEP)
	assert.True(t, sess.verifyPeer)
	require.NotEmpty(t, sess.objectDir)

	// QEMU's expected client credential trio exists.
	for _, name := range []string{"client-cert.pem", "client-key.pem", "ca-cert.pem"} {
		_, statErr := os.Stat(filepath.Join(sess.objectDir, name))
		require.NoError(t, statErr, name)
	}

	// The issued client certificate carries the ClientAuth EKU.
	require.NotNil(t, ca.lastReq)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ca.lastReq.ExtKeyUsage)
}

func TestCAMigrationTLS_EnsureTLSCreds_IssueError(t *testing.T) {
	ca := &fakeCAIssuer{issueErr: errors.New("ca down")}
	prov := newCAMigrationTLS(ca, t.TempDir(), logging.DefaultLogger())

	_, err := prov.EnsureTLSCreds(context.Background(), &fakeMigrationSession{}, &compute.IncomingEndpoint{})
	require.Error(t, err)
	var issueErr *ErrMigrationTLSIssue
	require.True(t, errors.As(err, &issueErr))
	assert.Equal(t, "client", issueErr.Role)
}

func TestCAMigrationTLS_EnsureTLSCreds_ObjectAddError(t *testing.T) {
	ca := &fakeCAIssuer{}
	prov := newCAMigrationTLS(ca, t.TempDir(), logging.DefaultLogger())

	_, err := prov.EnsureTLSCreds(context.Background(), &fakeMigrationSession{addErr: errors.New("qmp closed")}, &compute.IncomingEndpoint{})
	require.Error(t, err)
	var writeErr *ErrMigrationTLSWrite
	require.True(t, errors.As(err, &writeErr))
}

func TestCAMigrationTLS_MaterializeServerCreds(t *testing.T) {
	ca := &fakeCAIssuer{}
	prov := newCAMigrationTLS(ca, t.TempDir(), logging.DefaultLogger())

	dir, cleanup, err := prov.MaterializeServerCreds(context.Background(), "dest.example")
	require.NoError(t, err)
	require.NotEmpty(t, dir)

	for _, name := range []string{"server-cert.pem", "server-key.pem", "ca-cert.pem"} {
		_, statErr := os.Stat(filepath.Join(dir, name))
		require.NoError(t, statErr, name)
	}
	// Server cert carries the hostname SAN and ServerAuth EKU.
	require.NotNil(t, ca.lastReq)
	require.NotNil(t, ca.lastReq.SANS)
	assert.Equal(t, []string{"dest.example"}, ca.lastReq.SANS.DNS)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, ca.lastReq.ExtKeyUsage)

	// Cleanup removes the directory.
	cleanup()
	_, statErr := os.Stat(dir)
	assert.True(t, os.IsNotExist(statErr))
}

func TestCAMigrationTLS_MaterializeServerCreds_IssueError(t *testing.T) {
	ca := &fakeCAIssuer{issueErr: errors.New("ca down")}
	prov := newCAMigrationTLS(ca, t.TempDir(), logging.DefaultLogger())

	_, _, err := prov.MaterializeServerCreds(context.Background(), "dest.example")
	require.Error(t, err)
	var issueErr *ErrMigrationTLSIssue
	require.True(t, errors.As(err, &issueErr))
	assert.Equal(t, "server", issueErr.Role)
}

// scriptedIssuer is a migrationCertIssuer that returns a fixed issued
// certificate and CA bundle. Like the platform CA it refuses a request
// without a subject, and it records every request and bundle read.
type scriptedIssuer struct {
	issued      quicbaasca.IssuedCertificate
	bundle      []byte
	bundleErr   error
	requests    []*quicbaasca.CACertificateRequest
	bundleCalls int
}

func (s *scriptedIssuer) IssueCertificate(_ context.Context, req *quicbaasca.CACertificateRequest) (*quicbaasca.IssuedCertificate, error) {
	if req == nil || req.Subject.CommonName == "" {
		return nil, &MessageError{Msg: "certificate request has no common name"}
	}
	s.requests = append(s.requests, req)
	issued := s.issued
	return &issued, nil
}

func (s *scriptedIssuer) CABundle() ([]byte, error) {
	s.bundleCalls++
	if s.bundleErr != nil {
		return nil, s.bundleErr
	}
	return s.bundle, nil
}

func TestIssueCredsDir_CAMaterialAndFailures(t *testing.T) {
	leafPEM, keyPEM := generateSelfSigned("vm1.example")
	issuedCAPEM, _ := generateSelfSigned("issuing-ca")
	bundlePEM, _ := generateSelfSigned("bundle-ca")
	bundleDown := &MessageError{Msg: "bundle unavailable"}

	cases := []struct {
		name string
		// base returns the directory the provider writes under.
		base            func(t *testing.T) string
		issuer          *scriptedIssuer
		wantCA          []byte
		wantBundleCalls int
		check           func(t *testing.T, base string, err error)
	}{
		{
			name:            "no CA PEM on the issued certificate falls back to the bundle",
			base:            func(t *testing.T) string { return t.TempDir() },
			issuer:          &scriptedIssuer{issued: quicbaasca.IssuedCertificate{CertificatePEM: leafPEM, PrivateKeyPEM: keyPEM}, bundle: bundlePEM},
			wantCA:          bundlePEM,
			wantBundleCalls: 1,
		},
		{
			name:            "the issued CA PEM is used without reading the bundle",
			base:            func(t *testing.T) string { return t.TempDir() },
			issuer:          &scriptedIssuer{issued: quicbaasca.IssuedCertificate{CertificatePEM: leafPEM, PrivateKeyPEM: keyPEM, CACertificatePEM: issuedCAPEM}, bundle: bundlePEM},
			wantCA:          issuedCAPEM,
			wantBundleCalls: 0,
		},
		{
			name:            "a bundle failure is an issue error and writes nothing",
			base:            func(t *testing.T) string { return t.TempDir() },
			issuer:          &scriptedIssuer{issued: quicbaasca.IssuedCertificate{CertificatePEM: leafPEM, PrivateKeyPEM: keyPEM}, bundleErr: bundleDown},
			wantBundleCalls: 1,
			check: func(t *testing.T, base string, err error) {
				var issueErr *ErrMigrationTLSIssue
				require.ErrorAs(t, err, &issueErr)
				assert.Equal(t, "server", issueErr.Role)
				assert.ErrorIs(t, err, bundleDown)
				entries, readErr := os.ReadDir(base)
				require.NoError(t, readErr)
				assert.Empty(t, entries)
			},
		},
		{
			name:   "a base directory that is a file is a write error",
			base:   regularFile,
			issuer: &scriptedIssuer{issued: quicbaasca.IssuedCertificate{CertificatePEM: leafPEM, PrivateKeyPEM: keyPEM, CACertificatePEM: issuedCAPEM}},
			check: func(t *testing.T, base string, err error) {
				var writeErr *ErrMigrationTLSWrite
				require.ErrorAs(t, err, &writeErr)
				assert.True(t, strings.HasPrefix(writeErr.Path, filepath.Join(base, "server-")), writeErr.Path)
				assert.Error(t, writeErr.Cause)
			},
		},
		{
			name:   "an empty private key is refused and the directory removed",
			base:   func(t *testing.T) string { return t.TempDir() },
			issuer: &scriptedIssuer{issued: quicbaasca.IssuedCertificate{CertificatePEM: leafPEM, CACertificatePEM: issuedCAPEM}},
			check: func(t *testing.T, base string, err error) {
				var writeErr *ErrMigrationTLSWrite
				require.ErrorAs(t, err, &writeErr)
				assert.Equal(t, "server-key.pem", filepath.Base(writeErr.Path))
				var issueErr *ErrMigrationTLSIssue
				require.ErrorAs(t, err, &issueErr)
				assert.Equal(t, "server", issueErr.Role)
				assert.ErrorIs(t, err, os.ErrInvalid)
				entries, readErr := os.ReadDir(base)
				require.NoError(t, readErr)
				assert.Empty(t, entries, "a partial credential directory must not be left behind")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := tc.base(t)
			prov := newCAMigrationTLS(tc.issuer, base, logging.DefaultLogger())
			require.NotNil(t, prov)

			dir, err := prov.issueCredsDir(context.Background(), "server", "vm1.example", []string{"vm1.example"}, x509.ExtKeyUsageServerAuth)
			assert.Equal(t, tc.wantBundleCalls, tc.issuer.bundleCalls)
			require.Len(t, tc.issuer.requests, 1)
			assert.Equal(t, "vm1.example", tc.issuer.requests[0].Subject.CommonName)
			if tc.check != nil {
				require.Error(t, err)
				assert.Empty(t, dir)
				tc.check(t, base, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, base, filepath.Dir(dir))
			info, statErr := os.Stat(dir)
			require.NoError(t, statErr)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
			want := map[string][]byte{"server-cert.pem": leafPEM, "server-key.pem": keyPEM, "ca-cert.pem": tc.wantCA}
			for name, data := range want {
				got, readErr := os.ReadFile(filepath.Join(dir, name))
				require.NoError(t, readErr, name)
				assert.Equal(t, data, got, name)
			}
		})
	}
}
