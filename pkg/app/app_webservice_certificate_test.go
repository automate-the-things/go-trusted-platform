package app

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// errCARefused is the failure a faultingCA injects.
type errCARefused struct{ op string }

func (e errCARefused) Error() string { return "ca refused " + e.op }

// faultingCA wraps a working CA and fails the operations a test names. It
// records the requests it was handed so a test can assert what was asked.
type faultingCA struct {
	quicbaasca.CACertificateAuthority
	issueErr, csrErr, pemErr error

	csrRequests []*quicbaasca.CACertificateRequest
	issued      int
}

func (c *faultingCA) IssueCertificate(ctx context.Context, req *quicbaasca.CACertificateRequest) (*quicbaasca.IssuedCertificate, error) {
	if c.issueErr != nil {
		return nil, c.issueErr
	}
	c.issued++
	return c.CACertificateAuthority.IssueCertificate(ctx, req)
}

func (c *faultingCA) CreateCSR(ctx context.Context, req *quicbaasca.CACertificateRequest) ([]byte, error) {
	c.csrRequests = append(c.csrRequests, req)
	if c.csrErr != nil {
		return nil, c.csrErr
	}
	return c.CACertificateAuthority.CreateCSR(ctx, req)
}

func (c *faultingCA) PEM(ctx context.Context, attrs *xkmssdk.KeyAttributes) ([]byte, error) {
	if c.pemErr != nil {
		return nil, c.pemErr
	}
	return c.CACertificateAuthority.PEM(ctx, attrs)
}

// webServiceKeyAttrs builds the dedicated TLS key attributes
// initWebServiceKeyAttributes derives for a webservice without an IDevID.
func webServiceKeyAttrs(t *testing.T, a *App, ws *v1.Config) *xkmssdk.KeyAttributes {
	t.Helper()
	attrs, err := ws.Key.ToKeyAttributes()
	require.NoError(t, err)
	attrs.Parent = a.PlatformKS.SRKAttributes()
	attrs.CN = ws.Certificate.Subject.CommonName
	attrs.KeyType = xkmssdk.KeyTypeTLS
	attrs.TPMAttributes = &xkmssdk.TPMAttributes{}
	return attrs
}

func TestCoverage964c_IssueWebServiceCertificate(t *testing.T) {
	ctx := context.Background()
	a := newCAHarness(t)
	realCA := a.CA
	t.Cleanup(func() { a.CA = realCA })

	t.Run("local CA refusal is returned with its cause", func(t *testing.T) {
		refused := errCARefused{op: "issue"}
		ca := &faultingCA{CACertificateAuthority: realCA, issueErr: refused}
		a.CA = ca
		ws := harnessWebService("refused", "refused.coverage.internal")

		err := a.issueWebServiceCertificate(ctx, "refused", ws, webServiceKeyAttrs(t, a, ws), installOptional)
		require.ErrorAs(t, err, new(*WrappedError))
		require.ErrorIs(t, err, refused)
		require.Empty(t, ca.csrRequests, "no cross-sign CSR without an issued certificate")
	})

	t.Run("public ACME CSR refusal names the default SANs", func(t *testing.T) {
		refused := errCARefused{op: "csr"}
		ca := &faultingCA{CACertificateAuthority: realCA, csrErr: refused}
		a.CA = ca
		a.Hostmaster = "hostmaster@example.test"
		a.ACMEClient = &trustedca.ACMEClient{}
		a.ACMEConfig = &trustedca.ACMEConfig{Client: &trustedca.ACMEClientYAMLConfig{DirectoryURL: "https://acme.example/directory"}}
		t.Cleanup(func() { a.ACMEClient, a.ACMEConfig = nil, nil })
		ws := harnessWebService("public", "public.coverage.internal")
		ws.Certificate.ACME = &common.ACMEIdentityConfig{Challenge: "http-01"}

		err := a.issueWebServiceCertificate(ctx, "public", ws, webServiceKeyAttrs(t, a, ws), installOptional)
		require.ErrorAs(t, err, new(*WrappedError))
		require.ErrorIs(t, err, refused)
		require.Len(t, ca.csrRequests, 1)
		req := ca.csrRequests[0]
		assert.Equal(t, "public.coverage.internal", req.Subject.CommonName)
		assert.Equal(t, []string{"public.coverage.internal"}, req.SANS.DNS)
		assert.Equal(t, []string{"hostmaster@example.test"}, req.SANS.Email)
		assert.Zero(t, ca.issued, "the public ACME path never issues from the local CA")
	})

	t.Run("cross-sign CSR refusal keeps the local certificate", func(t *testing.T) {
		ca := &faultingCA{CACertificateAuthority: realCA, csrErr: errCARefused{op: "csr"}}
		a.CA = ca
		ws := harnessWebService("xsign", "xsign.coverage.internal")
		ws.Certificate.ACME = &common.ACMEIdentityConfig{CrossSign: &trustedca.ACMECrossSignConfig{DirectoryURL: "https://xsign.example/directory"}}
		attrs := webServiceKeyAttrs(t, a, ws)

		require.NoError(t, a.issueWebServiceCertificate(ctx, "xsign", ws, attrs, installOptional))
		assert.Equal(t, 1, ca.issued)
		require.Len(t, ca.csrRequests, 1, "the cross-sign CSR was attempted")
		_, err := realCA.PEM(ctx, attrs)
		require.NoError(t, err, "the locally issued certificate is stored")
	})

	t.Run("renewal without an installer fails", func(t *testing.T) {
		a.CA = realCA
		ws := harnessWebService("renew", "renew.coverage.internal")

		err := a.issueWebServiceCertificate(ctx, "renew", ws, webServiceKeyAttrs(t, a, ws), installRequired)
		var missing ErrCertInstallerMissing
		require.ErrorAs(t, err, &missing)
		assert.Equal(t, "renew", missing.Webservice)
	})
}

func TestCoverage964c_InitWebServiceKeyAttributes(t *testing.T) {
	ctx := context.Background()
	a := newCAHarness(t)
	realCA := a.CA
	t.Cleanup(func() { a.CA = realCA })

	for name, platformPolicy := range map[string]bool{"plain key": false, "platform policy key": true} {
		t.Run(name+": a lookup failure that is not not-found is fatal", func(t *testing.T) {
			refused := errCARefused{op: "pem"}
			a.CA = &faultingCA{CACertificateAuthority: realCA, pemErr: refused}
			ws := harnessWebService("lookup", "lookup.coverage.internal")
			ws.Key.PlatformPolicy = platformPolicy

			err := a.initWebServiceKeyAttributes(ctx, ws)
			require.ErrorAs(t, err, new(*WrappedError))
			require.ErrorIs(t, err, refused)
			assert.NotContains(t, a.WebServiceKeyAttributes, "lookup")
		})
	}

	t.Run("an unparseable key configuration is refused", func(t *testing.T) {
		a.CA = realCA
		ws := harnessWebService("badkey", "badkey.coverage.internal")
		ws.Key.KeyAlgorithm = "ROT13"

		require.Error(t, a.initWebServiceKeyAttributes(ctx, ws))
		assert.NotContains(t, a.WebServiceKeyAttributes, "badkey")
	})
}

// TestCoverage964b_IssueWebServiceCertificate issues a webservice certificate
// from the local CA with configured and localhost SANs; a configured
// cross-sign that cannot run leaves the local certificate in service.
func TestCoverage964b_IssueWebServiceCertificate(t *testing.T) {
	ctx := context.Background()
	a := newCAHarness(t)
	a.DebugFlag = true
	a.CAConfig.IncludeLocalhostSANS = true
	a.ACMEConfig = &trustedca.ACMEConfig{}

	ws := harnessWebService("web", "web.coverage.internal")
	ws.ACME = &v1.ACMEConfig{Enabled: true}
	ws.Certificate.SANS = &quicbaasca.CASubjectAlternativeNames{DNS: []string{"web.coverage.internal", "alt.coverage.internal"}}
	ws.Certificate.ACME = &common.ACMEIdentityConfig{CrossSign: &trustedca.ACMECrossSignConfig{DirectoryURL: "https://127.0.0.1:1/directory"}}
	require.NoError(t, a.initWebServiceKeyAttributes(ctx, ws))

	issued, err := a.CA.PEM(ctx, a.WebServiceKeyAttributes["web"])
	require.NoError(t, err)
	block, _ := pem.Decode(issued)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	require.Subset(t, cert.DNSNames, []string{"web.coverage.internal", "alt.coverage.internal", "localhost", "localhost.localdomain"})
	require.Contains(t, cert.EmailAddresses, "root@localhost")
}
