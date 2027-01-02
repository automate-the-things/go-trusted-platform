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

package v1

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance/issuancetest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/adminclaim"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// routeSystemTenant is app.SystemTenantID, whose package imports this one.
const routeSystemTenant = "system"

// readOnlyTokens is a token validator that knows one token: an administrator
// of the system tenant with device:read.
type readOnlyTokens struct{ known string }

func (v readOnlyTokens) Validate(_ context.Context, token, _, _, _ string) (*platformtoken.AuthorizedContext, error) {
	if token != v.known {
		return nil, errors.New("unknown token")
	}
	return &platformtoken.AuthorizedContext{
		Subject: "reader", TenantID: routeSystemTenant,
		Scopes: []string{"device:read"}, Roles: []string{common.ROLE_ADMIN},
	}, nil
}

// seederGate is the full route table on a TLS listener that verifies a client
// certificate when one is given, with the production token middleware and the
// production verifier of the administrator's certificate.
type seederGate struct {
	*deviceRoutesFixture
	ca     *issuancetest.CA
	server *httptest.Server
	token  string
}

func newSeederGate(t *testing.T) *seederGate {
	t.Helper()
	gate := &seederGate{deviceRoutesFixture: newDeviceRoutesFixture(t), ca: issuancetest.NewCA(t), token: strings.Repeat("r", 8)}

	anchor := filepath.Join(t.TempDir(), "ca-chain.crt")
	require.NoError(t, os.WriteFile(anchor,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gate.ca.Root.Raw}), 0o600))
	verifier := (&HandlerRegistry{params: RegistryParams{
		Logger: testLogger(), AdminTrustAnchorPath: anchor, TenantID: routeSystemTenant,
	}}).AdminCertificateVerifier()
	require.NotNil(t, verifier)

	tokens, err := iammw.NewPlatformTokenMiddleware(testLogger(), response.NewResponseWriter(testLogger(), nil),
		readOnlyTokens{known: gate.token}, iammw.PlatformTokenConfig{AllowBearer: true})
	require.NoError(t, err)

	gate.server = httptest.NewUnstartedServer(newGatedTestRouter(t, &testHandlerRegistry{
		tokenHandler:          &anonymousAuth{},
		platformToken:         tokens,
		adminCertificate:      verifier,
		deviceTemplateService: gate.templates,
		deviceProfileService:  gate.profiles,
	}))
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(gate.ca.Root)
	gate.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: clientCAs}
	gate.server.StartTLS()
	t.Cleanup(gate.server.Close)
	return gate
}

// bundle issues the administrator's certificate of a tenant with the identity
// /init gives it (TestInitAdminBundle_PassesTheAdminClaimVerifier holds the
// real bundle to the same verifier) and reads it back as the orchestrator does.
func (g *seederGate) bundle(t *testing.T, tenantID string) *tls.Certificate {
	t.Helper()
	key := issuancetest.RSAKey(t)
	issued, err := g.ca.SignCSR(context.Background(), issuancetest.CSR(t, key, common.AdminUsername), &quicbaasca.SignOptions{
		ValidityDays:      1,
		KeyUsage:          x509.KeyUsageDigitalSignature,
		ExtKeyUsage:       []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SPIFFETrustDomain: "tp.internal",
		TenantID:          tenantID,
	})
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admin.crt"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issued.Raw}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "admin.key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	certificate, err := bootstrap.LoadAdminCertificate(dir)
	require.NoError(t, err)
	return certificate
}

func (g *seederGate) serverCAs() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(g.server.Certificate())
	return pool
}

func (g *seederGate) seed(t *testing.T, certificate *tls.Certificate) error {
	t.Helper()
	template := filepath.Join(t.TempDir(), "worker.yaml")
	require.NoError(t, os.WriteFile(template, []byte("domain: template.local\n"), 0o600))
	node := bootstrap.NodeConfig{Hostname: "node-01", Role: bootstrap.RoleWorker, MACs: []string{"00:25:90:00:02:aa"}}
	return bootstrap.NewSeeder(bootstrap.SeederParams{
		ControlPlaneAddr: g.server.Listener.Addr().String(),
		Config: &bootstrap.BootstrapConfig{
			Platform:  bootstrap.PlatformGlobalConfig{Domain: "test.local"},
			Templates: map[string]string{bootstrap.RoleWorker: template},
			Nodes:     []bootstrap.NodeConfig{node},
		},
		Discovered:        []bootstrap.DiscoveredNode{{NodeConfig: node, DiscoveredMACs: node.MACs}},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		CPCAPool:          g.serverCAs(),
		ServerName:        "example.com",
		ClientCertificate: certificate,
	}).Seed(context.Background())
}

// status sends one request over the listener and returns its status.
func (g *seederGate) status(t *testing.T, certificate *tls.Certificate, method, target, body, bearer string) int {
	t.Helper()
	config := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: g.serverCAs(), ServerName: "example.com"}
	if certificate != nil {
		config.Certificates = []tls.Certificate{*certificate}
	}
	transport := &http.Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(context.Background(), method, g.server.URL+target, strings.NewReader(body))
	require.NoError(t, err)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	return resp.StatusCode
}

// With the administrator's certificate the seeder passes the production gate
// and everything it writes belongs to the system tenant.
func TestSeederGate_SeedsWithTheAdminBundle(t *testing.T) {
	gate := newSeederGate(t)
	require.NoError(t, gate.seed(t, gate.bundle(t, routeSystemTenant)))

	for _, entityType := range []string{storedTemplates, storedProfiles} {
		rows := gate.stored(entityType)
		require.Len(t, rows, 1, entityType)
		for _, row := range rows {
			assert.Contains(t, row, `"tenant_id":"`+routeSystemTenant+`"`)
		}
	}
}

// Without the system administrator's certificate the seed is refused and
// stores nothing, and a request gets 401.
func TestSeederGate_RefusesEveryOtherCaller(t *testing.T) {
	gate := newSeederGate(t)
	for name, certificate := range map[string]*tls.Certificate{
		"no certificate":                  nil,
		"administrator of another tenant": gate.bundle(t, routeTenantB),
	} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, gate.seed(t, certificate))
			for _, target := range []string{
				seederTemplates, seederTemplates + "/1/create-profile", "/api/v1/device/templates/1/create-profile",
			} {
				assert.Equal(t, http.StatusUnauthorized,
					gate.status(t, certificate, http.MethodPost, target, roleTemplateBody("other.example.com"), ""), target)
			}
			assert.Empty(t, gate.stored(storedTemplates))
			assert.Empty(t, gate.stored(storedProfiles))
		})
	}
}

// The certificate opens the seeder's routes only, and a token sent beside it
// is judged as a token.
func TestSeederGate_CertificateOpensTheSeedersRoutesOnly(t *testing.T) {
	gate := newSeederGate(t)
	admin := gate.bundle(t, routeSystemTenant)

	for _, target := range []string{"/api/v1/device/templates", profileRoutes} {
		assert.Equal(t, http.StatusUnauthorized, gate.status(t, admin, http.MethodGet, target, "", ""), target)
	}
	assert.Equal(t, http.StatusUnauthorized,
		gate.status(t, admin, http.MethodPost, seederTemplates, roleTemplateBody("a.example.com"), "unknown"))
	assert.Equal(t, http.StatusForbidden,
		gate.status(t, admin, http.MethodPost, seederTemplates, roleTemplateBody("a.example.com"), gate.token))
	assert.Empty(t, gate.stored(storedTemplates))
}

// Without a readable trust anchor or a tenant no certificate is accepted.
func TestAdminCertificateVerifier_NeedsAnAnchorAndATenant(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.crt")
	for name, params := range map[string]RegistryParams{
		"no anchor":         {TenantID: routeSystemTenant},
		"unreadable anchor": {AdminTrustAnchorPath: missing, TenantID: routeSystemTenant},
		"no tenant":         {AdminTrustAnchorPath: missing},
	} {
		params.Logger = testLogger()
		assert.Nil(t, (&HandlerRegistry{params: params}).AdminCertificateVerifier(), name)
	}
	assert.Error(t, adminclaim.NewCertificateVerifier(x509.NewCertPool(), common.AdminUsername, routeSystemTenant).VerifyConnection(nil))
}
