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
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
)

// shippedCATemplates lists every configs/platform file with a
// certificate-authority section.
func shippedCATemplates(t *testing.T) []string {
	t.Helper()
	var paths []string
	root := filepath.Join(configRoot, "platform")
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc map[string]any
		if yaml.Unmarshal(raw, &doc) != nil {
			return nil
		}
		if _, ok := doc["certificate-authority"]; ok {
			paths = append(paths, path)
		}
		return nil
	}))
	require.NotEmpty(t, paths)
	return paths
}

// TestShippedTemplates_SelectedCANamesTheIntermediate holds every shipped
// platform file to an issuing CA that is not the root, a root that allows
// one CA below it and an intermediate that allows none.
func TestShippedTemplates_SelectedCANamesTheIntermediate(t *testing.T) {
	for _, path := range shippedCATemplates(t) {
		t.Run(path, func(t *testing.T) {
			ca := loadTemplate(t, path).CAConfig
			require.NotNil(t, ca)
			require.Greater(t, len(ca.Identity), 1, "a root and an intermediate")
			require.Greater(t, ca.SelectedCA, 0, "selected-ca names the intermediate")
			require.Less(t, ca.SelectedCA, len(ca.Identity), "selected-ca names an identity")
			assert.True(t, ca.Identity[0].IsRoot, "identity 0 is the root")
			assert.False(t, ca.Identity[ca.SelectedCA].IsRoot, "the issuing CA is not the root")
			assert.Equal(t, 1, ca.Identity[0].MaxPathLength, "root max-path-length")
			assert.True(t, ca.Identity[ca.SelectedCA].MaxPathLengthZero, "intermediate max-path-length-zero")
			assert.Zero(t, ca.Identity[ca.SelectedCA].MaxPathLength, "intermediate max-path-length")
		})
	}
}

// TestSelectedCA_FlagAndConfig: the --intermediate flag wins only above 0;
// else selected-ca counts; 0 with an intermediate is 1; an index outside the
// identities, or of an identity no CA is built from, is a typed error.
func TestSelectedCA_FlagAndConfig(t *testing.T) {
	identities := func(n int) *trustedca.CAConfig {
		return &trustedca.CAConfig{Identity: make([]quicbaasca.CAIdentity, n)}
	}
	withSelected := func(n, selected int) *trustedca.CAConfig {
		c := identities(n)
		c.SelectedCA = selected
		return c
	}
	for _, tc := range []struct {
		name   string
		cfg    *trustedca.CAConfig
		flag   int
		want   int
		outOfR bool
		unsupp bool
	}{
		{name: "flag unset uses selected-ca", cfg: withSelected(3, 1), want: 1},
		{name: "flag wins", cfg: withSelected(3, 2), flag: 1, want: 1},
		{name: "selected-ca 2 of three", cfg: withSelected(3, 2), unsupp: true},
		{name: "flag 2 of three", cfg: withSelected(3, 1), flag: 2, unsupp: true},
		{name: "0 with two identities is 1", cfg: identities(2), want: 1},
		{name: "0 with only a root is 0", cfg: identities(1), want: 0},
		{name: "selected-ca past the identities", cfg: withSelected(2, 2), outOfR: true},
		{name: "flag past the identities", cfg: identities(2), flag: 5, outOfR: true},
		{name: "negative selected-ca", cfg: withSelected(2, -1), outOfR: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveSelectedCA(tc.cfg, tc.flag)
			if tc.outOfR {
				var target *ErrSelectedCAOutOfRange
				require.True(t, errors.As(err, &target), "got %v", err)
				assert.Equal(t, len(tc.cfg.Identity), target.Identities)
				return
			}
			if tc.unsupp {
				var target *ErrSelectedCAUnsupported
				require.ErrorAs(t, err, &target)
				assert.Equal(t, 2, target.Index)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestInit_SelectedCAIsCheckedBeforeTheStores: Init refuses an index outside
// the identities, from the file or the flag, before a datastore starts, and
// hands the stores the effective index otherwise. Not parallel: it replaces
// initStoresFn.
func TestInit_SelectedCAIsCheckedBeforeTheStores(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selected int
		params   *AppInitParams
		index    int
		refused  bool
		noIDs    bool
	}{
		{name: "selected-ca without identities", selected: 1, index: 1, refused: true, noIDs: true},
		{name: "unset without identities", refused: true, noIDs: true},
		{name: "flag without identities", params: &AppInitParams{PlatformCA: 1}, index: 1, refused: true, noIDs: true},
		{name: "selected-ca past the identities", selected: 7, index: 7, refused: true},
		{name: "negative selected-ca", selected: -1, index: -1, refused: true},
		{name: "flag past the identities", selected: 1, params: &AppInitParams{PlatformCA: 5}, index: 5, refused: true},
		{name: "unset is the intermediate", index: 1},
		{name: "flag wins over an unusable selected-ca", selected: 7, params: &AppInitParams{PlatformCA: 1}, index: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := secretsFileBackendApp(t, "memory")
			a.CAConfig = &trustedca.CAConfig{
				SelectedCA: tc.selected,
				Identity:   make([]quicbaasca.CAIdentity, 2),
			}
			if tc.noIDs {
				a.CAConfig.Identity = nil
			}
			starts, seen := 0, 0
			stubStoresFn(t, func(a *App) {
				starts++
				seen = a.CAConfig.SelectedCA
			})
			stopAtWebServices(a)

			_, err := a.Init(context.Background(), tc.params)
			if !tc.refused {
				require.ErrorAs(t, err, new(ErrWebServiceValidation), "Init gets past the stores")
				assert.Equal(t, 1, starts)
				assert.Equal(t, tc.index, seen, "the index the stores see")
				return
			}
			var target *ErrSelectedCAOutOfRange
			require.ErrorAs(t, err, &target)
			assert.Equal(t, tc.index, target.Index)
			assert.Zero(t, starts, "no datastore starts")
		})
	}
}

// TestInit_FailedAttemptKeepsTheConfiguredCA: the --intermediate flag of a
// startup that fails after the check does not reach a retry on the same App
// without the flag, which is refused for the file's own index. Not parallel:
// it replaces initStoresFn.
func TestInit_FailedAttemptKeepsTheConfiguredCA(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	a.CAConfig = &trustedca.CAConfig{
		SelectedCA: 7,
		Identity:   make([]quicbaasca.CAIdentity, 2),
	}
	starts, seen := 0, 0
	stubStoresFn(t, func(a *App) {
		starts++
		seen = a.CAConfig.SelectedCA
	})
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), &AppInitParams{PlatformCA: 1})
	require.ErrorAs(t, err, new(ErrWebServiceValidation), "Init gets past the stores")
	assert.Equal(t, 1, seen, "the attempt uses the flag")
	assert.Equal(t, 7, a.CAConfig.SelectedCA, "the configured index is back")

	_, err = a.Init(context.Background(), &AppInitParams{})
	var target *ErrSelectedCAOutOfRange
	require.ErrorAs(t, err, &target)
	assert.Equal(t, 7, target.Index)
	assert.Equal(t, 1, starts, "the retry starts no datastore")
}

// TestInit_NoCAConfiguration: an absent certificate-authority section selects
// no issuing CA, so Init starts the stores. Not parallel: it replaces
// initStoresFn.
func TestInit_NoCAConfiguration(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	require.Nil(t, a.CAConfig)
	starts := 0
	stubStoresFn(t, func(*App) { starts++ })
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), &AppInitParams{PlatformCA: 1})
	require.ErrorAs(t, err, new(ErrWebServiceValidation), "Init gets past the stores")
	assert.Equal(t, 1, starts)
}

// TestInitStores_SelectedCAOutOfRange: initStores itself returns the typed
// error, not an index panic, when it runs without Init's check.
func TestInitStores_SelectedCAOutOfRange(t *testing.T) {
	a := newTemplateApp(t, EnvTest)
	a.CAConfig.SelectedCA = len(a.CAConfig.Identity)
	require.ErrorAs(t, a.initStores(), new(*ErrSelectedCAOutOfRange))
	assert.Nil(t, a.daoFactory, "no datastore starts")
}

// TestCAInstance_IssuerIsTheSelectedIdentity: a certificate the CA issues is
// signed by the identity selected-ca names, and a third identity, which the
// SDK builds no CA from, is refused by both constructors instead of having
// identity 1 issue under its storage directory.
func TestCAInstance_IssuerIsTheSelectedIdentity(t *testing.T) {
	a := newCAHarness(t)
	ctx := context.Background()
	selected := a.CAConfig.Identity[a.CAConfig.SelectedCA]

	issuer, err := a.CA.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, selected.Subject.CommonName, issuer.Subject.CommonName)
	leaf := provisionHarnessEKCert(t, a)
	assert.Equal(t, selected.Subject.CommonName, leaf.Issuer.CommonName)
	require.NoError(t, leaf.CheckSignatureFrom(issuer))

	third := selected
	third.Subject.CommonName = "third-ca.example.internal"
	a.CAConfig.Identity = append(a.CAConfig.Identity[:2:2], third)
	so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
	require.NoError(t, err)

	var target *ErrSelectedCAUnsupported
	_, err = a.initCAInstance(ctx, so, user, &AppInitParams{PlatformCA: 2})
	require.ErrorAs(t, err, &target)
	a.CAConfig.SelectedCA = 2
	_, err = a.loadCAInstance(ctx, so, user)
	require.ErrorAs(t, err, &target)
	assert.NoDirExists(t, filepath.Join(a.PlatformDir, "ca", third.Subject.CommonName))
}

// TestCAInstance_PathLengths: the CA built from the integration config's
// path lengths has a root that allows one CA below it and an issuing
// intermediate that allows none, so a leaf under the intermediate verifies
// and a leaf under a further CA it signs does not.
func TestCAInstance_PathLengths(t *testing.T) {
	a := newCAHarness(t)

	root, err := a.CA.TrustedRoot()
	require.NoError(t, err)
	intermediate, err := a.CA.CACertificate()
	require.NoError(t, err)

	assert.Equal(t, 1, root.MaxPathLen, "root path length")
	assert.False(t, root.MaxPathLenZero)
	assert.Equal(t, 0, intermediate.MaxPathLen, "intermediate path length")
	assert.True(t, intermediate.MaxPathLenZero, "intermediate path length is written as 0")
	assert.True(t, intermediate.IsCA)
	assert.NotEqual(t, root.Raw, intermediate.Raw, "the issuing CA is the intermediate")
	assert.Equal(t, root.Subject.String(), intermediate.Issuer.String())

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	sign := func(serial int64, tmpl, parent *x509.Certificate, signer any) *x509.Certificate {
		tmpl.SerialNumber = big.NewInt(serial)
		tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	leafTemplate := func(cn string) *x509.Certificate {
		return &x509.Certificate{
			Subject:     pkix.Name{CommonName: cn},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
	}
	further := sign(1, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "further-ca"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, intermediate, a.CA)
	underIntermediate := sign(2, leafTemplate("leaf-under-intermediate"), intermediate, a.CA)
	underFurther := sign(3, leafTemplate("leaf-under-further"), further, key)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intermediate)
	intermediates.AddCert(further)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now}

	_, err = underIntermediate.Verify(opts)
	require.NoError(t, err, "a leaf under the intermediate verifies")

	_, err = underFurther.Verify(opts)
	require.Error(t, err, "a CA under the intermediate breaks its path length")
	var invalid x509.CertificateInvalidError
	require.True(t, errors.As(err, &invalid), "got %v", err)
	assert.Equal(t, x509.TooManyIntermediates, invalid.Reason)
}
