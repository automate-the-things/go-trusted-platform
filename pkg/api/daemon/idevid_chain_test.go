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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"bytes"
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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// installRecordingTPM records the IDevID certificate it is given.
type installRecordingTPM struct {
	*idevIDTestTPM
	installed *x509.Certificate
}

func (r *installRecordingTPM) ProvisionIDevIDCert(cert *x509.Certificate) error {
	if err := r.idevIDTestTPM.ProvisionIDevIDCert(cert); err != nil {
		return err
	}
	r.installed = cert
	return nil
}

func (r *installRecordingTPM) IDevIDCertificate() (*x509.Certificate, error) {
	if r.installed != nil {
		return r.installed, nil
	}
	return r.idevIDTestTPM.IDevIDCertificate()
}

// chainFixture is an IDevID service that keeps chains in dir, and a device
// certificate with the two certificates above it.
type chainFixture struct {
	svc                        *IDevIDGRPCService
	tpm                        *installRecordingTPM
	dir                        string
	root, intermediate, device *x509.Certificate
}

func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	svc, fake := createIDevIDTestServiceWithTPM(t)
	f := &chainFixture{svc: svc, tpm: &installRecordingTPM{idevIDTestTPM: fake}, dir: t.TempDir()}
	svc.SetTPM2Service(f.tpm)
	svc.SetPlatformDir(f.dir)
	f.root, f.intermediate, f.device = issueDeviceChain(t)
	return f
}

// issueDeviceChain issues a root, an intermediate and a device certificate.
// Every call uses the same names and new keys.
func issueDeviceChain(t *testing.T) (root, intermediate, device *x509.Certificate) {
	t.Helper()
	return issueDeviceChainUntil(t, time.Now().Add(time.Hour))
}

// issueDeviceChainUntil is issueDeviceChain with an intermediate that expires
// at intermediateEnd.
func issueDeviceChainUntil(t *testing.T, intermediateEnd time.Time) (root, intermediate, device *x509.Certificate) {
	t.Helper()
	issue := func(serial int64, cn string, isCA bool, end time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              end,
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert, key
	}
	end := time.Now().Add(time.Hour)
	root, rootKey := issue(1, "Device Root CA", true, end, nil, nil)
	intermediate, intermediateKey := issue(2, "Device Intermediate CA", true, intermediateEnd, root, rootKey)
	device, _ = issue(3, "device-1", false, end, intermediate, intermediateKey)
	return root, intermediate, device
}

func pemCertificates(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, cert := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return out
}

func (f *chainFixture) install(request []byte) error {
	_, err := f.svc.InstallIDevIDCertificate(context.Background(),
		&platformv1.InstallIDevIDCertificateRequest{CertificatePem: request})
	return err
}

// files are the names in the directory of the kept chain.
func (f *chainFixture) files(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(app.IDevIDChainPath(f.dir)))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestInstallIDevIDCertificate_KeepsTheIntermediates(t *testing.T) {
	f := newChainFixture(t)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a certificate")})
	request := append(pemCertificates(f.device, f.root), key...)
	request = append(request, pemCertificates(f.intermediate)...)

	require.NoError(t, f.install(request))

	assert.Equal(t, f.device.Raw, f.tpm.installed.Raw)
	kept, err := os.ReadFile(app.IDevIDChainPath(f.dir))
	require.NoError(t, err)
	assert.Equal(t, string(pemCertificates(f.device, f.intermediate, f.root)), string(kept),
		"the device certificate, then its issuers up to the root, and nothing else")
	assert.Equal(t, []string{filepath.Base(app.IDevIDChainPath(f.dir))}, f.files(t))
}

func TestInstallIDevIDCertificate_ForeignIntermediateRefused(t *testing.T) {
	f := newChainFixture(t)
	require.NoError(t, f.install(pemCertificates(f.device, f.intermediate, f.root)))
	before, err := os.ReadFile(app.IDevIDChainPath(f.dir))
	require.NoError(t, err)
	f.tpm.installed = nil
	_, foreign, _ := issueDeviceChain(t)

	err = f.install(pemCertificates(f.device, f.intermediate, foreign))

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), app.ErrForeignChainCertificate{
		Subject: foreign.Subject.String(), Serial: "2", Device: f.device.Subject.String(),
	}.Error())
	assert.Nil(t, f.tpm.installed, "the certificate is not installed")
	after, err := os.ReadFile(app.IDevIDChainPath(f.dir))
	require.NoError(t, err)
	assert.Equal(t, before, after, "the kept chain is untouched")
	assert.Len(t, f.files(t), 1, "no staged file is left")
}

func TestInstallIDevIDCertificate_WithoutIntermediates(t *testing.T) {
	f := newChainFixture(t)
	require.NoError(t, f.install(pemCertificates(f.device, f.intermediate)))

	require.NoError(t, f.install(pemCertificates(f.device)))

	assert.NotNil(t, f.tpm.installed)
	assert.Empty(t, f.files(t), "the issuers of the earlier install are dropped")
}

func TestInstallIDevIDCertificate_ChainNotKept(t *testing.T) {
	t.Run("the TPM refuses the certificate", func(t *testing.T) {
		f := newChainFixture(t)
		f.tpm.writeIDevIDCertErr = errors.New("install failed")

		require.Error(t, f.install(pemCertificates(f.device, f.intermediate)))
		assert.Empty(t, f.files(t))
	})
	t.Run("an issuer cannot be parsed", func(t *testing.T) {
		f := newChainFixture(t)
		broken := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("broken")})

		err := f.install(append(pemCertificates(f.device), broken...))

		assert.Equal(t, codes.InvalidArgument, status.Code(err))
		assert.Nil(t, f.tpm.installed)
	})
	t.Run("an issuer block is damaged", func(t *testing.T) {
		f := newChainFixture(t)
		whole := pemCertificates(f.intermediate)
		for name, damaged := range map[string][]byte{
			"cut short":  whole[:len(whole)/2],
			"bad base64": bytes.Replace(whole, []byte("MII"), []byte("M!!"), 1),
		} {
			request := append(pemCertificates(f.device), damaged...)

			err := f.install(append(request, pemCertificates(f.root)...))

			assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
			assert.ErrorContains(t, err, "damaged", name)
			assert.Nil(t, f.tpm.installed, name)
			assert.Empty(t, f.files(t), name)

			err = f.install(request)

			assert.Equal(t, codes.InvalidArgument, status.Code(err), name)
			assert.Nil(t, f.tpm.installed, name)
		}
	})
	t.Run("no platform directory", func(t *testing.T) {
		f := newChainFixture(t)
		f.svc.SetPlatformDir("")

		err := f.install(pemCertificates(f.device, f.intermediate))

		assert.Equal(t, codes.FailedPrecondition, status.Code(err))
		assert.Nil(t, f.tpm.installed)
	})
	t.Run("the directory cannot be made", func(t *testing.T) {
		f := newChainFixture(t)
		file := filepath.Join(f.dir, "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		f.svc.SetPlatformDir(file)

		err := f.install(pemCertificates(f.device, f.intermediate))

		assert.Equal(t, codes.Internal, status.Code(err))
		assert.Nil(t, f.tpm.installed)
	})
	t.Run("the record cannot be replaced", func(t *testing.T) {
		f := newChainFixture(t)
		require.NoError(t, os.MkdirAll(app.IDevIDChainPath(f.dir), 0o700))

		err := f.install(pemCertificates(f.device, f.intermediate))

		assert.Equal(t, codes.Internal, status.Code(err))
		assert.Len(t, f.files(t), 1, "the staged file is dropped")
	})
}

func TestDeleteIDevIDCertificate_RemovesTheKeptChain(t *testing.T) {
	remove := func(f *chainFixture) error {
		_, err := f.svc.DeleteIDevIDCertificate(context.Background(), &platformv1.DeleteIDevIDCertificateRequest{})
		return err
	}
	t.Run("removed with the certificate", func(t *testing.T) {
		f := newChainFixture(t)
		require.NoError(t, f.install(pemCertificates(f.device, f.intermediate)))

		require.NoError(t, remove(f))
		assert.Empty(t, f.files(t))
	})
	t.Run("kept while the certificate stays", func(t *testing.T) {
		f := newChainFixture(t)
		require.NoError(t, f.install(pemCertificates(f.device, f.intermediate)))
		f.tpm.deleteIDevIDCertErr = errors.New("delete failed")

		require.Error(t, remove(f))
		assert.Len(t, f.files(t), 1)
	})
	t.Run("a record that cannot be removed is reported", func(t *testing.T) {
		f := newChainFixture(t)
		require.NoError(t, os.MkdirAll(filepath.Join(app.IDevIDChainPath(f.dir), "x"), 0o700))

		assert.Equal(t, codes.Internal, status.Code(remove(f)))
	})
}
