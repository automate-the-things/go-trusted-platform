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
	"errors"
	"os"
	"path/filepath"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning"
)

func newChainKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// A CA that changed its key issues a certificate for the new key in its own
// name, signed with the old key. It is self-issued and not a root.
func TestOrderIDevIDIssuers_SelfIssuedIsNotTheRoot(t *testing.T) {
	oldKey, newKey, deviceKey := newChainKey(t), newChainKey(t), newChainKey(t)
	root := issueTestCert(t, 1, "Root", true, oldKey.Public(), nil, oldKey)
	rollover := issueTestCert(t, 2, "Root", true, newKey.Public(), root, oldKey)
	device := issueTestCert(t, 3, "device", false, deviceKey.Public(), rollover, newKey)
	require.Equal(t, rollover.RawIssuer, rollover.RawSubject)

	got, err := orderIDevIDIssuers(device, []*x509.Certificate{root, rollover})

	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{rollover, root}, got)
}

// Certificates that signed each other have no root. The path over them ends
// once each is on it.
func TestOrderIDevIDIssuers_EndsOnALoop(t *testing.T) {
	aKey, bKey, deviceKey := newChainKey(t), newChainKey(t), newChainKey(t)
	for name, names := range map[string][2]string{
		"two names": {"A", "B"},
		"one name":  {"A", "A"},
	} {
		t.Run(name, func(t *testing.T) {
			aRoot := issueTestCert(t, 1, names[0], true, aKey.Public(), nil, aKey)
			bByA := issueTestCert(t, 2, names[1], true, bKey.Public(), aRoot, aKey)
			aByB := issueTestCert(t, 3, names[0], true, aKey.Public(), bByA, bKey)
			device := issueTestCert(t, 4, "device", false, deviceKey.Public(), aByB, aKey)

			got, err := orderIDevIDIssuers(device, []*x509.Certificate{bByA, aByB})

			require.NoError(t, err)
			assert.Equal(t, []*x509.Certificate{aByB, bByA}, got)
		})
	}
}

// keptIDevIDChain reads the kept record of platformDir and checks that
// nothing staged is left beside it.
func keptIDevIDChain(t *testing.T, platformDir string) []*x509.Certificate {
	t.Helper()
	path := IDevIDChainPath(platformDir)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	chain, err := provisioning.ParseCertificateChain(raw)
	require.NoError(t, err)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	return chain
}

func TestInstallDisklessIdentity_KeepsTheIssuers(t *testing.T) {
	setup := func(t *testing.T) (*App, *bootingDisklessTPM, *disklessPKI, *disklessIdentity) {
		tpm := newBootingDisklessTPM(t)
		pki := newDisklessPKI(t, tpm.iak.Public())
		other := newDisklessPKI(t, tpm.iak.Public())
		app := disklessApp(tpm.strictDisklessTPM)
		app.TPM, app.CA, app.PlatformDir = tpm, &importingCA{}, t.TempDir()
		delivery := pki.delivery()
		// The bundle may hold the CA of other nodes too.
		delivery.CABundle = pemChain(other.root, pki.root, pki.intermediate)
		identity, err := app.checkDisklessIdentity(delivery)
		require.NoError(t, err)
		return app, tpm, pki, identity
	}

	t.Run("in order up to the root", func(t *testing.T) {
		app, _, pki, identity := setup(t)
		require.NoError(t, app.installDisklessIdentity(context.Background(), identity))
		assert.Equal(t, []*x509.Certificate{pki.idevid, pki.intermediate, pki.root}, keptIDevIDChain(t, app.PlatformDir))
	})
	t.Run("not when the TPM refuses the certificate", func(t *testing.T) {
		app, tpm, _, identity := setup(t)
		tpm.storeErr = errors.New("nv full")
		require.ErrorIs(t, app.installDisklessIdentity(context.Background(), identity), tpm.storeErr)
		assertNoIDevIDChain(t, app.PlatformDir)
	})
	t.Run("nothing is stored when they cannot be kept", func(t *testing.T) {
		app, tpm, _, identity := setup(t)
		app.PlatformDir = ""
		require.ErrorIs(t, app.installDisklessIdentity(context.Background(), identity), ErrIDevIDChainDirMissing{})
		assert.Nil(t, tpm.storedIAK)
		assert.Nil(t, tpm.storedIDevID)
	})
}

// assertKeptUpToRoot checks that the kept chain starts at the IDevID
// certificate in the TPM store and ends at the root of the CA of a, each
// certificate signed by the next.
func assertKeptUpToRoot(t *testing.T, a *App) {
	t.Helper()
	device, err := a.TPM.IDevIDCertificate()
	require.NoError(t, err)
	root, err := a.CA.RootCertificate(device)
	require.NoError(t, err)
	kept := keptIDevIDChain(t, a.PlatformDir)
	assert.Equal(t, device.Raw, kept[0].Raw)
	assert.Equal(t, root.Raw, kept[len(kept)-1].Raw)
	for i, cert := range kept[1:] {
		assert.NoError(t, kept[i].CheckSignatureFrom(cert))
	}
}

// caIssuedCert is a certificate in DER that the CA of a issued for a new key.
func caIssuedCert(t *testing.T, a *App, cn string) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, newChainKey(t))
	require.NoError(t, err)
	cert, err := a.CA.SignCSR(context.Background(),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}),
		&quicbaasca.SignOptions{ValidityDays: 1})
	require.NoError(t, err)
	return cert.Raw
}

// recordingCertTPM stores the identity certificates without the check that they
// are for the keys of the TPM. Creating the IDevID key of a TPM opens a policy
// session, which does not run in FIPS-only mode.
// TestCoverage964_ProvisionPlatformIdentity stores them in a TPM.
type recordingCertTPM struct {
	xkmssdk.TrustedPlatformModule
	iak, idevid *x509.Certificate
	idevidErr   error
}

func (r *recordingCertTPM) ProvisionIAKCert(cert *x509.Certificate) error {
	r.iak = cert
	return nil
}

func (r *recordingCertTPM) ProvisionIDevIDCert(cert *x509.Certificate) error {
	if r.idevidErr != nil {
		return r.idevidErr
	}
	r.idevid = cert
	return nil
}

func (r *recordingCertTPM) IDevIDCertificate() (*x509.Certificate, error) {
	if r.idevid == nil {
		return nil, errors.New("no IDevID certificate stored")
	}
	return r.idevid, nil
}

func TestStoreLocalIdentity_KeepsTheIssuers(t *testing.T) {
	a := newCAHarness(t)
	iak, idevid := caIssuedCert(t, a, "iak"), caIssuedCert(t, a, "idevid")
	tpm := &recordingCertTPM{TrustedPlatformModule: a.TPM}
	a.TPM = tpm

	// Runs first: nothing is kept yet that the refusal could leave behind.
	t.Run("not when the TPM refuses the certificate", func(t *testing.T) {
		tpm.idevidErr = errors.New("nv full")
		defer func() { tpm.idevidErr = nil }()
		require.ErrorIs(t, a.storeLocalIdentity(context.Background(), a.CA, iak, idevid), tpm.idevidErr)
		assertNoIDevIDChain(t, a.PlatformDir)
	})
	t.Run("in order up to the root", func(t *testing.T) {
		require.NoError(t, a.storeLocalIdentity(context.Background(), a.CA, iak, idevid))
		assert.Equal(t, iak, tpm.iak.Raw)
		assert.Equal(t, idevid, tpm.idevid.Raw)
		assertKeptUpToRoot(t, a)
	})
}
