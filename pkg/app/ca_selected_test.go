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
	"testing"
	"time"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// caConfigRoots are the trees that ship platform configurations with a
// certificate-authority section.
var caConfigRoots = []string{configRoot, examplesDir, "../../test/integration"}

// caConfigs returns every YAML file under roots with a certificate-authority
// section. Each root must contribute at least one.
func caConfigs(t *testing.T, roots ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, root := range roots {
		before := len(out)
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(path) != ".yaml" {
				return err
			}
			doc, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var top struct {
				CA map[string]any `yaml:"certificate-authority"`
			}
			if err := yaml.Unmarshal(doc, &top); err != nil {
				return err
			}
			if len(top.CA) > 0 {
				out[path] = doc
			}
			return nil
		})
		require.NoError(t, err)
		require.Greater(t, len(out), before, "no CA configuration found under %s", root)
	}
	return out
}

// TestShippedConfigs_SelectTheIntermediate loads every shipped configuration
// with a CA through both loaders: selected-ca names the intermediate, the
// root allows one CA below it and the intermediate none.
func TestShippedConfigs_SelectTheIntermediate(t *testing.T) {
	for path, doc := range caConfigs(t, caConfigRoots...) {
		t.Run(path, func(t *testing.T) {
			require.NoError(t, CheckPlatformConfigYAML(doc))
			v := platformViper(t, string(doc))
			require.NoError(t, CheckPlatformConfigViper(v))
			var fromViper, fromYAML App
			require.NoError(t, v.Unmarshal(&fromViper, config.DecodeHook()))
			require.NoError(t, config.DecodeYAML(doc, &fromYAML))

			for loader, ca := range map[string]*trustedca.CAConfig{"viper": fromViper.CAConfig, "yaml": fromYAML.CAConfig} {
				require.NotNil(t, ca, loader)
				require.Equal(t, 1, ca.SelectedCA, "%s: selected-ca names the intermediate", loader)
				require.Len(t, ca.Identity, 2, loader)
				root, intermediate := ca.Identity[0], ca.Identity[1]
				assert.NotEqual(t, root.Subject.CommonName, intermediate.Subject.CommonName, loader)
				assert.Equal(t, 1, root.MaxPathLength, "%s: root path length", loader)
				assert.False(t, root.MaxPathLengthZero, loader)
				assert.Zero(t, intermediate.MaxPathLength, "%s: intermediate path length", loader)
				assert.True(t, intermediate.MaxPathLengthZero, "%s: the zero path length is explicit, not absent", loader)

				selected, err := resolveSelectedCA(ca, 0)
				require.NoError(t, err)
				assert.Equal(t, 1, selected, loader)
			}
		})
	}
}

// TestBuildConfigs_CarryNoPlatformCA covers build/integration, whose vtpm
// config writes its passwords as integers and so does not decode: its keys
// are checked without decoding it.
func TestBuildConfigs_CarryNoPlatformCA(t *testing.T) {
	for path, doc := range caConfigs(t, "../../build/integration") {
		require.NoError(t, CheckPlatformConfigYAML(doc), path)
	}
}

// TestCheckPlatformConfig_RefusesPlatformCA refuses the retired key on both
// load paths, and only that key: the section's other extra keys stay accepted.
func TestCheckPlatformConfig_RefusesPlatformCA(t *testing.T) {
	const retired = "certificate-authority:\n  require-password: true\n  platform-ca: 1\n"
	const current = "certificate-authority:\n  require-password: true\n  selected-ca: 1\n"

	err := CheckPlatformConfigYAML([]byte(retired))
	assert.Equal(t, []string{"certificate-authority.platform-ca"}, unknownPaths(t, err))
	assert.Contains(t, err.Error(), "line 3")
	err = CheckPlatformConfigViper(platformViper(t, retired))
	assert.Equal(t, []string{"certificate-authority.platform-ca"}, unknownPaths(t, err))

	require.NoError(t, CheckPlatformConfigYAML([]byte(current)))
	require.NoError(t, CheckPlatformConfigViper(platformViper(t, current)))
}

// TestLoadConfig_ReportsUndecodableCA refuses a CA section that does not
// decode when the configuration is unmarshalled, instead of selecting a
// default issuer.
func TestLoadConfig_ReportsUndecodableCA(t *testing.T) {
	v := platformViper(t, "certificate-authority:\n  selected-ca: intermediate\n")
	require.Error(t, v.Unmarshal(&App{}, config.DecodeHook()))
}

func TestResolveSelectedCA_IssuerIsBuilt(t *testing.T) {
	tests := []struct {
		name                           string
		identities, selected, override int
		want                           int
		refused                        bool
	}{
		{"selected-ca names the intermediate", 2, 1, 0, 1, false},
		{"an unset key is the intermediate, never the root", 2, 0, 0, 1, false},
		{"a single root issues", 1, 0, 0, 0, false},
		{"the override names the intermediate", 2, 0, 1, 1, false},
		{"the override wins over the key", 2, 7, 1, 1, false},
		{"a single root has no intermediate", 1, 1, 0, 0, true},
		{"only the first intermediate is built", 3, 2, 0, 0, true},
		{"an override past the first intermediate", 3, 1, 2, 0, true},
		{"a negative key", 2, -1, 0, 0, true},
		{"a negative override keeps the key", 2, 1, -1, 1, false},
		{"no identities", 0, 0, 0, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &trustedca.CAConfig{SelectedCA: tt.selected, Identity: defaultCAConfig().Identity[:0]}
			for range tt.identities {
				cfg.Identity = append(cfg.Identity, defaultCAConfig().Identity[0])
			}
			got, err := resolveSelectedCA(cfg, tt.override)
			if tt.refused {
				var outOfRange *ErrSelectedCAOutOfRange
				var unsupported *ErrSelectedCAUnsupported
				if errors.As(err, &outOfRange) {
					assert.Equal(t, tt.identities, outOfRange.Identities)
				} else {
					require.ErrorAs(t, err, &unsupported)
				}
				assert.Contains(t, err.Error(), "selected CA index")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestCA_RefusesAnIssuerThatIsNotBuilt covers the three callers: an index
// that names no CA stops the start with a typed error, not a panic.
func TestCA_RefusesAnIssuerThatIsNotBuilt(t *testing.T) {
	newApp := func(t *testing.T) *App {
		a := loadTemplate(t, integrationConfig)
		a.Logger = logging.DefaultLogger()
		a.PlatformDir = t.TempDir()
		a.Environment = EnvTest
		a.CAConfig.SelectedCA = 2
		return a
	}
	requireRefused := func(err error) {
		t.Helper()
		var refused *ErrSelectedCAOutOfRange
		require.ErrorAs(t, err, &refused)
		require.Equal(t, ErrSelectedCAOutOfRange{Index: 2, Identities: 2}, *refused)
	}

	requireRefused(newApp(t).initStores())

	a := newApp(t)
	so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
	require.NoError(t, err)
	requireRefused(a.LoadCA(context.Background(), so, user))
	_, err = a.InitCA(context.Background(), so, user, &AppInitParams{})
	requireRefused(err)
}

// TestCA_ShippedHierarchyPathLengths creates the CA of a shipped
// configuration and holds its certificates to RFC 5280 §4.2.1.9: the root
// carries pathLenConstraint 1, the intermediate 0, the intermediate is the
// platform's issuer, and a chain with a further CA beneath it does not verify.
func TestCA_ShippedHierarchyPathLengths(t *testing.T) {
	a := newCAHarness(t)

	root, err := a.CA.TrustedRoot()
	require.NoError(t, err)
	issuer, err := a.CA.CACertificate()
	require.NoError(t, err)

	require.True(t, root.IsCA)
	require.Equal(t, 1, root.MaxPathLen, "root pathLenConstraint")
	require.True(t, issuer.IsCA)
	require.Equal(t, 0, issuer.MaxPathLen, "intermediate pathLenConstraint")
	require.True(t, issuer.MaxPathLenZero, "the constraint is present and zero")
	require.Equal(t, a.CAConfig.Identity[1].Subject.CommonName, issuer.Subject.CommonName, "the intermediate issues")
	require.NoError(t, issuer.CheckSignatureFrom(root))

	signer, err := a.CA.Signer(context.Background())
	require.NoError(t, err)
	issue := func(cn string, isCA bool, parent *x509.Certificate, parentKey any) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
			KeyUsage:              x509.KeyUsageDigitalSignature,
		}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert, key
	}
	leaf, _ := issue("leaf", false, issuer, signer)
	subCA, subKey := issue("sub-ca", true, issuer, signer)
	subLeaf, _ := issue("sub-leaf", false, subCA, subKey)

	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	intermediates.AddCert(issuer)
	intermediates.AddCert(subCA)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}

	_, err = leaf.Verify(opts)
	require.NoError(t, err, "a leaf of the intermediate verifies")
	_, err = subLeaf.Verify(opts)
	var invalid x509.CertificateInvalidError
	require.ErrorAs(t, err, &invalid)
	require.Equal(t, x509.TooManyIntermediates, invalid.Reason)
}
