// Copyright (c) 2025 Automate The Things, LLC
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
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// hold makes the device hold device, with kept as the file of its chain.
func (f *chainFixture) hold(t *testing.T, device *x509.Certificate, kept ...*x509.Certificate) {
	t.Helper()
	require.NoError(t, f.tpm.ProvisionIDevIDCert(device))
	path := app.IDevIDChainPath(f.dir)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, pemCertificates(kept...), 0o600))
}

// trustRoots makes roots the platform's anchors.
func (f *chainFixture) trustRoots(t *testing.T, roots ...*x509.Certificate) {
	t.Helper()
	anchor, err := trust.NewAnchor(trust.AnchorSourceFunc(func(context.Context) ([]*x509.Certificate, error) {
		return roots, nil
	}))
	require.NoError(t, err)
	f.svc.SetPlatformAnchor(anchor)
}

// chain asks for the chain and checks that want are its certificates.
func (f *chainFixture) chain(t *testing.T, want ...*x509.Certificate) *platformv1.IDevIDChainVerdict {
	t.Helper()
	resp, err := f.svc.GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})
	require.NoError(t, err)
	var got []string
	for _, cert := range resp.GetCertificates() {
		got = append(got, string(cert.GetPem()))
	}
	var wanted []string
	for _, cert := range want {
		wanted = append(wanted, string(pemCertificates(cert)))
	}
	assert.Equal(t, wanted, got)
	return resp.GetVerdict()
}

func TestGetIDevIDChain_Valid(t *testing.T) {
	f := newChainFixture(t)
	f.trustRoots(t, f.root)
	require.NoError(t, f.install(pemCertificates(f.device, f.root, f.intermediate)))

	verdict := f.chain(t, f.device, f.intermediate, f.root)

	assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_VALID, verdict.GetStatus(), verdict.GetReason())
	assert.Zero(t, verdict.GetPosition())
	assert.Empty(t, verdict.GetCertificate())
	assert.Empty(t, verdict.GetReason())
}

func TestGetIDevIDChain_UnknownRootNamed(t *testing.T) {
	f := newChainFixture(t)
	f.hold(t, f.device, f.device, f.intermediate, f.root)
	otherRoot, _, _ := issueDeviceChain(t)
	assertRootNamed := func(t *testing.T) *platformv1.IDevIDChainVerdict {
		t.Helper()
		verdict := f.chain(t, f.device, f.intermediate, f.root)
		assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID, verdict.GetStatus())
		assert.EqualValues(t, 3, verdict.GetPosition())
		assert.Equal(t, f.root.Subject.String(), verdict.GetCertificate())
		assert.NotEmpty(t, verdict.GetReason())
		return verdict
	}

	t.Run("the anchor is another root of the same name", func(t *testing.T) {
		f.trustRoots(t, otherRoot)
		assertRootNamed(t)
	})
	t.Run("no anchor is set", func(t *testing.T) {
		f.svc.SetPlatformAnchor(nil)
		assert.Contains(t, assertRootNamed(t).GetReason(), (&trust.ErrAnchorUnavailable{}).Error())
	})
}

func TestGetIDevIDChain_ExpiredIntermediateNamed(t *testing.T) {
	f := newChainFixture(t)
	root, intermediate, device := issueDeviceChainUntil(t, time.Now().Add(-time.Minute))
	f.trustRoots(t, root)
	f.hold(t, device, device, intermediate, root)

	verdict := f.chain(t, device, intermediate, root)

	assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INVALID, verdict.GetStatus())
	assert.EqualValues(t, 2, verdict.GetPosition())
	assert.Equal(t, intermediate.Subject.String(), verdict.GetCertificate())
	assert.Contains(t, verdict.GetReason(), "expired")
}

func TestGetIDevIDChain_MissingIntermediateIsIncomplete(t *testing.T) {
	assertMissing := func(t *testing.T, verdict *platformv1.IDevIDChainVerdict, position int, missing string) {
		t.Helper()
		assert.Equal(t, platformv1.IDevIDChainStatus_IDEVID_CHAIN_STATUS_INCOMPLETE, verdict.GetStatus())
		assert.EqualValues(t, position, verdict.GetPosition())
		assert.Equal(t, missing, verdict.GetCertificate())
		assert.NotEmpty(t, verdict.GetReason())
	}

	t.Run("the kept chain has a gap", func(t *testing.T) {
		f := newChainFixture(t)
		f.trustRoots(t, f.root)
		f.hold(t, f.device, f.device, f.root)
		assertMissing(t, f.chain(t, f.device), 2, f.intermediate.Subject.String())
	})
	t.Run("the root is missing", func(t *testing.T) {
		f := newChainFixture(t)
		f.trustRoots(t, f.root)
		f.hold(t, f.device, f.device, f.intermediate)
		assertMissing(t, f.chain(t, f.device, f.intermediate), 3, f.root.Subject.String())
	})
	t.Run("no chain is kept", func(t *testing.T) {
		f := newChainFixture(t)
		f.trustRoots(t, f.root)
		require.NoError(t, f.install(pemCertificates(f.device)))
		assertMissing(t, f.chain(t, f.device), 2, f.intermediate.Subject.String())
	})
	t.Run("no platform directory", func(t *testing.T) {
		f := newChainFixture(t)
		f.svc.SetPlatformDir("")
		require.NoError(t, f.tpm.ProvisionIDevIDCert(f.device))
		assertMissing(t, f.chain(t, f.device), 2, f.intermediate.Subject.String())
	})
	t.Run("the kept chain is another device certificate's", func(t *testing.T) {
		f := newChainFixture(t)
		f.trustRoots(t, f.root)
		_, _, replaced := issueDeviceChain(t)
		f.hold(t, f.device, replaced, f.intermediate, f.root)
		assertMissing(t, f.chain(t, f.device), 2, f.intermediate.Subject.String())
	})
}

func TestGetIDevIDChain_Refused(t *testing.T) {
	get := func(f *chainFixture) error {
		_, err := f.svc.GetIDevIDChain(context.Background(), &platformv1.GetIDevIDChainRequest{})
		return err
	}
	t.Run("no TPM", func(t *testing.T) {
		f := newChainFixture(t)
		f.svc.tpm2Service = nil
		assert.Equal(t, codes.FailedPrecondition, status.Code(get(f)))
	})
	t.Run("no device certificate", func(t *testing.T) {
		f := newChainFixture(t)
		f.tpm.readIDevIDCertErr = errors.New("not found")
		assert.Equal(t, codes.NotFound, status.Code(get(f)))
	})
	t.Run("the kept chain is damaged", func(t *testing.T) {
		f := newChainFixture(t)
		f.hold(t, f.device, f.device)
		require.NoError(t, os.WriteFile(app.IDevIDChainPath(f.dir), []byte("-----BEGIN CERTIFICATE-----\n"), 0o600))
		assert.Equal(t, codes.Internal, status.Code(get(f)))
	})
	t.Run("the kept chain cannot be read", func(t *testing.T) {
		f := newChainFixture(t)
		f.hold(t, f.device, f.device)
		require.NoError(t, os.Remove(app.IDevIDChainPath(f.dir)))
		require.NoError(t, os.Mkdir(app.IDevIDChainPath(f.dir), 0o700))
		assert.Equal(t, codes.Internal, status.Code(get(f)))
	})
}
