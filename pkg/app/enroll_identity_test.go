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
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// enrollmentRefused is a typed refusal from the enrollment server.
type enrollmentRefused struct{ reason string }

func (e enrollmentRefused) Error() string { return "enrollment refused: " + e.reason }

// enrollingApp is an App configured for ACME device enrollment, with a TPM
// certificate store and a CA that record what they are given.
func enrollingApp(t *testing.T, challenge string) (*App, *bootingDisklessTPM, *importingCA) {
	t.Helper()
	platform := &App{}
	yaml := "acme:\n  client:\n    enrollment:\n      challenge: " + challenge + "\n"
	require.NoError(t, config.DecodeYAML([]byte(yaml), platform))
	tpm := newBootingDisklessTPM(t)
	ca := &importingCA{}
	platform.Hostname = "node-1.example"
	platform.PlatformDir = t.TempDir()
	platform.Logger = logging.DefaultLogger()
	platform.TPM = tpm
	platform.CA = ca
	return platform, tpm, ca
}

// enrolledCerts is an issuing CA and the IAK and IDevID it issued.
func enrolledCerts(t *testing.T) *enrolledIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer := issueTestCert(t, 1, "cp-intermediate", true, key.Public(), nil, key)
	return &enrolledIdentity{
		chain:  []*x509.Certificate{issuer},
		iak:    issueTestCert(t, 2, "node-1-iak", false, key.Public(), issuer, key),
		idevid: issueTestCert(t, 3, "node-1-idevid", false, key.Public(), issuer, key),
	}
}

func TestEnrollIdentity_StoresWhatEnrollmentIssued(t *testing.T) {
	platform, tpm, ca := enrollingApp(t, "enroll-01")
	issued := enrolledCerts(t)
	var asked *trustedca.ACMEEnrollmentConfig
	platform.enrollDevice = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		asked = cfg
		return issued, nil
	}

	idevid, err := platform.EnrollIdentity(context.Background())

	require.NoError(t, err)
	assert.Same(t, issued.idevid, idevid)
	require.NotNil(t, asked)
	assert.Equal(t, "enroll-01", asked.Challenge)
	assert.Equal(t, "node-1.example", asked.CommonName)
	assert.NotNil(t, asked.TPMModule)
	assert.Same(t, issued.iak, tpm.storedIAK)
	assert.Same(t, issued.idevid, tpm.storedIDevID)
	assert.Equal(t, []*x509.Certificate{issued.chain[0], issued.iak, issued.idevid}, ca.imported,
		"the issuing chain is imported before the leaves")
}

func TestEnrollIdentity_EnrollmentFailureKeepsItsTypedError(t *testing.T) {
	platform, tpm, ca := enrollingApp(t, "endorse-01")
	platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		return nil, enrollmentRefused{reason: "EAB rejected"}
	}

	idevid, err := platform.EnrollIdentity(context.Background())

	assert.Nil(t, idevid)
	var refused enrollmentRefused
	require.True(t, errors.As(err, &refused), "got %v", err)
	assert.Equal(t, "EAB rejected", refused.reason)
	assert.Nil(t, tpm.storedIAK)
	assert.Nil(t, tpm.storedIDevID)
	assert.Empty(t, ca.imported)
}

func TestEnrollIdentity_TPMStoreFailure(t *testing.T) {
	platform, tpm, _ := enrollingApp(t, "enroll-01")
	tpm.storeErr = errors.New("NV write refused")
	issued := enrolledCerts(t)
	platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		return issued, nil
	}

	idevid, err := platform.EnrollIdentity(context.Background())

	assert.Nil(t, idevid)
	var wrapped *WrappedError
	require.True(t, errors.As(err, &wrapped), "got %v", err)
	assert.ErrorIs(t, err, tpm.storeErr)
}

// A server that issued no IDevID leaves the caller to refuse: the
// installer's enrollNBDIdentity does.
func TestEnrollIdentity_NoIDevIDIssued(t *testing.T) {
	platform, tpm, _ := enrollingApp(t, "enroll-01")
	issued := enrolledCerts(t)
	issued.idevid = nil
	platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		return issued, nil
	}

	idevid, err := platform.EnrollIdentity(context.Background())

	require.NoError(t, err)
	assert.Nil(t, idevid)
	assert.Same(t, issued.iak, tpm.storedIAK)
}

func TestEnrollIdentity_Unavailable(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*App)
		missing string
	}{
		{"no acme section", func(a *App) { a.ACMEConfig = nil }, "the acme.client.enrollment configuration"},
		{"no enrollment", func(a *App) { a.ACMEConfig.Client.Enrollment = nil }, "the acme.client.enrollment configuration"},
		{"no TPM", func(a *App) { a.TPM = nil }, "an open TPM"},
		{"no CA", func(a *App) { a.CA = nil }, "the platform CA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			platform, _, _ := enrollingApp(t, "enroll-01")
			tt.mutate(platform)

			idevid, err := platform.EnrollIdentity(context.Background())

			assert.Nil(t, idevid)
			var unavailable ErrEnrollmentUnavailable
			require.True(t, errors.As(err, &unavailable), "got %v", err)
			assert.Equal(t, tt.missing, unavailable.Missing)
			assert.Nil(t, platform.ACMEClient)
		})
	}
}

// With no test seam, EnrollIdentity enrols through the SDK ACME client, whose
// own refusal comes back unchanged and leaves nothing stored.
func TestEnrollIdentity_ThroughTheSDKClient(t *testing.T) {
	platform, tpm, ca := enrollingApp(t, "bogus-01")
	platform.ACMEClient = &trustedca.ACMEClient{}

	idevid, err := platform.EnrollIdentity(context.Background())

	assert.Nil(t, idevid)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid enrollment config")
	assert.Nil(t, tpm.storedIDevID)
	assert.Empty(t, ca.imported)
}

// enrolledChain is an IDevID and an IAK issued by an intermediate, with the
// chain an enrollment server sends: the intermediate, then the root.
func enrolledChain(t *testing.T, tpm *bootingDisklessTPM) (*enrolledIdentity, *disklessPKI) {
	t.Helper()
	pki := newDisklessPKI(t, tpm.iak.Public())
	return &enrolledIdentity{
		iak:    pki.iak,
		idevid: pki.idevid,
		chain:  []*x509.Certificate{pki.intermediate, pki.root},
	}, pki
}

// assertNoIDevIDChain checks that neither a record nor a staged file is left.
func assertNoIDevIDChain(t *testing.T, platformDir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(filepath.Dir(IDevIDChainPath(platformDir)), "*"))
	require.NoError(t, err)
	hidden, err := filepath.Glob(filepath.Join(filepath.Dir(IDevIDChainPath(platformDir)), ".*"))
	require.NoError(t, err)
	assert.Empty(t, append(left, hidden...))
}

func enrollWith(platform *App, issued *enrolledIdentity) (*x509.Certificate, error) {
	platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
		return issued, nil
	}
	return platform.EnrollIdentity(context.Background())
}

func TestEnrollIdentity_KeepsTheIssuedChain(t *testing.T) {
	platform, tpm, _ := enrollingApp(t, "enroll-01")
	issued, pki := enrolledChain(t, tpm)

	_, err := enrollWith(platform, issued)

	require.NoError(t, err)
	kept, err := os.ReadFile(IDevIDChainPath(platform.PlatformDir))
	require.NoError(t, err)
	assert.Equal(t, pemChain(pki.idevid, pki.intermediate, pki.root), string(kept),
		"the device certificate, then its issuers up to the root")
	info, err := os.Stat(IDevIDChainPath(platform.PlatformDir))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	entries, err := os.ReadDir(filepath.Dir(IDevIDChainPath(platform.PlatformDir)))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no staged file is left")
}

func TestEnrollIdentity_ForeignChainCertificateRefused(t *testing.T) {
	platform, tpm, ca := enrollingApp(t, "enroll-01")
	issued, _ := enrolledChain(t, tpm)
	foreign := newDisklessPKI(t, tpm.iak.Public()).intermediate // same name, another key
	issued.chain = append(issued.chain, foreign)

	idevid, err := enrollWith(platform, issued)

	assert.Nil(t, idevid)
	var refused ErrForeignChainCertificate
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, foreign.Subject.String(), refused.Subject)
	assert.Nil(t, tpm.storedIAK)
	assert.Nil(t, tpm.storedIDevID)
	assert.Empty(t, ca.imported)
	assertNoIDevIDChain(t, platform.PlatformDir)
}

func TestEnrollIdentity_StoreFailureLeavesNoChain(t *testing.T) {
	platform, tpm, _ := enrollingApp(t, "enroll-01")
	issued, _ := enrolledChain(t, tpm)
	tpm.storeErr = errors.New("NV write refused")

	_, err := enrollWith(platform, issued)

	require.ErrorIs(t, err, tpm.storeErr)
	assertNoIDevIDChain(t, platform.PlatformDir)
}

func TestEnrollIdentity_ChainCannotBeKept(t *testing.T) {
	t.Run("no platform directory", func(t *testing.T) {
		platform, tpm, ca := enrollingApp(t, "enroll-01")
		issued, _ := enrolledChain(t, tpm)
		platform.PlatformDir = ""

		_, err := enrollWith(platform, issued)

		var noDir ErrIDevIDChainDirMissing
		require.ErrorAs(t, err, &noDir)
		assert.Nil(t, tpm.storedIDevID)
		assert.Empty(t, ca.imported)
	})
	t.Run("the directory cannot be made", func(t *testing.T) {
		platform, tpm, ca := enrollingApp(t, "enroll-01")
		issued, _ := enrolledChain(t, tpm)
		platform.PlatformDir = filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(platform.PlatformDir, nil, 0o600))

		_, err := enrollWith(platform, issued)

		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		assert.Nil(t, tpm.storedIDevID)
		assert.Empty(t, ca.imported)
	})
	t.Run("the record cannot be replaced", func(t *testing.T) {
		platform, tpm, _ := enrollingApp(t, "enroll-01")
		issued, _ := enrolledChain(t, tpm)
		record := IDevIDChainPath(platform.PlatformDir)
		require.NoError(t, os.MkdirAll(record, 0o700))

		_, err := enrollWith(platform, issued)

		var wrapped *WrappedError
		require.ErrorAs(t, err, &wrapped)
		entries, err := os.ReadDir(filepath.Dir(record))
		require.NoError(t, err)
		assert.Len(t, entries, 1, "the staged file is dropped")
	})
}

// An enrollment without a chain drops the record of the certificate it
// replaces.
func TestEnrollIdentity_NoChainDropsTheEarlierRecord(t *testing.T) {
	platform, tpm, _ := enrollingApp(t, "enroll-01")
	issued, _ := enrolledChain(t, tpm)
	_, err := enrollWith(platform, issued)
	require.NoError(t, err)
	require.FileExists(t, IDevIDChainPath(platform.PlatformDir))

	issued.chain = nil
	_, err = enrollWith(platform, issued)

	require.NoError(t, err)
	assertNoIDevIDChain(t, platform.PlatformDir)
}

func TestOrderIDevIDIssuers(t *testing.T) {
	pki := newDisklessPKI(t, newBootingDisklessTPM(t).iak.Public())
	other := newDisklessPKI(t, newBootingDisklessTPM(t).iak.Public())
	tests := []struct {
		name     string
		device   *x509.Certificate
		supplied []*x509.Certificate
		want     []*x509.Certificate
		foreign  *x509.Certificate
	}{
		{name: "none", device: pki.idevid},
		{
			name: "any order, repeats and the device certificate", device: pki.idevid,
			supplied: []*x509.Certificate{pki.root, pki.idevid, pki.intermediate, pki.root},
			want:     []*x509.Certificate{pki.intermediate, pki.root},
		},
		{
			name: "no root", device: pki.idevid,
			supplied: []*x509.Certificate{pki.intermediate}, want: []*x509.Certificate{pki.intermediate},
		},
		{
			name: "a root without the certificate below it", device: pki.idevid,
			supplied: []*x509.Certificate{pki.root}, foreign: pki.root,
		},
		{
			name: "the issuer's name with another key", device: pki.idevid,
			supplied: []*x509.Certificate{other.intermediate}, foreign: other.intermediate,
		},
		{
			name: "another certificate of the same issuer", device: pki.idevid,
			supplied: []*x509.Certificate{pki.intermediate, pki.iak}, foreign: pki.iak,
		},
		{
			name: "a self-signed device certificate has no issuers", device: pki.root,
			supplied: []*x509.Certificate{pki.intermediate}, foreign: pki.intermediate,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := orderIDevIDIssuers(tt.device, tt.supplied)
			if tt.foreign != nil {
				assert.Equal(t, ErrForeignChainCertificate{
					Subject: tt.foreign.Subject.String(),
					Serial:  tt.foreign.SerialNumber.Text(16),
					Device:  tt.device.Subject.String(),
				}, err)
				assert.Contains(t, err.Error(), tt.foreign.Subject.CommonName)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestErrEnrollmentUnavailable_Error(t *testing.T) {
	err := ErrEnrollmentUnavailable{Missing: "an open TPM"}
	assert.Equal(t, "app: device enrollment is unavailable: an open TPM is missing", err.Error())
	assert.NotEqual(t, err.Error(), ErrEnrollmentUnavailable{Missing: "the platform CA"}.Error())
}

func TestCoverage964c_EnrollIdentity(t *testing.T) {
	ctx := context.Background()

	t.Run("CA import refusals are logged, the TPM store still receives both", func(t *testing.T) {
		platform, tpm, ca := enrollingApp(t, "enroll-01")
		ca.refuse = errCARefused{op: "import"}
		issued := enrolledCerts(t)
		platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
			return issued, nil
		}

		idevid, err := platform.EnrollIdentity(ctx)
		require.NoError(t, err)
		assert.Same(t, issued.idevid, idevid)
		assert.Equal(t, []*x509.Certificate{issued.chain[0], issued.iak, issued.idevid}, ca.imported)
		assert.Same(t, issued.iak, tpm.storedIAK)
		assert.Same(t, issued.idevid, tpm.storedIDevID)
	})

	t.Run("no chain and no IAK still stores the IDevID", func(t *testing.T) {
		platform, tpm, ca := enrollingApp(t, "enroll-01")
		issued := enrolledCerts(t)
		issued.chain, issued.iak = nil, nil
		platform.enrollDevice = func(context.Context, *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
			return issued, nil
		}

		idevid, err := platform.EnrollIdentity(ctx)
		require.NoError(t, err)
		assert.Same(t, issued.idevid, idevid)
		assert.Equal(t, []*x509.Certificate{issued.idevid}, ca.imported)
		assert.Nil(t, tpm.storedIAK)
	})

	t.Run("the preferred-IP macro is resolved before enrollment", func(t *testing.T) {
		platform, _, _ := enrollingApp(t, "enroll-01")
		platform.ACMEConfig.Client.Enrollment.IPAddress = "${PREFERRED_IP}"
		platform.preferredIPv4 = func() net.IP { return net.IPv4(192, 0, 2, 10) }
		var asked *trustedca.ACMEEnrollmentConfig
		platform.enrollDevice = func(_ context.Context, cfg *trustedca.ACMEEnrollmentConfig) (*enrolledIdentity, error) {
			asked = cfg
			return nil, enrollmentRefused{reason: "stop after the request"}
		}

		_, err := platform.EnrollIdentity(ctx)
		require.ErrorAs(t, err, &enrollmentRefused{})
		require.NotNil(t, asked)
		assert.Equal(t, "192.0.2.10", asked.IPAddress)
		assert.NotEqual(t, "${PREFERRED_IP}", asked.IPAddress)
	})
}
