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
// identities is a typed error, not a panic.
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
	}{
		{name: "flag unset uses selected-ca", cfg: withSelected(3, 2), want: 2},
		{name: "flag 2 wins", cfg: withSelected(3, 1), flag: 2, want: 2},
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
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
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
