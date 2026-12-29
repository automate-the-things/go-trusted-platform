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

//go:build codec_msgpack

package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	apirest "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdksdn "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/sdn"
)

// certificateBundle is a TLS bundle whose client certificate, trusted by the
// server, names the user operator, or email when set, of tenant.
func certificateBundle(t *testing.T, tenant, email string) *testutil.TestTLSBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(4),
		Subject:      pkix.Name{CommonName: "operator", OrganizationalUnit: []string{tenant}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if email != "" {
		template.Subject.CommonName = "somebody"
		template.EmailAddresses = []string{email}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	bundle := testutil.GenerateTestTLSBundle(t)
	bundle.CAPool.AddCert(leaf)
	bundle.ClientCert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	return bundle
}

// topologyCertificateTransports connects, without a token, a client whose
// certificate the transport's own authenticator turns into a wildcard grant.
var topologyCertificateTransports = map[string]func(*testing.T, *SDNService, *testutil.TestTLSBundle) grpc.ClientConnInterface{
	"REST daemon": func(t *testing.T, svc *SDNService, bundle *testutil.TestTLSBundle) grpc.ClientConnInterface {
		guard := apirest.NewScopeGuard(nil, newTestMTLSPeerAuthenticator(t, bundle.CAPool), nil)
		return serveTopologyREST(t, bundle, daemonTopologyRoutes(t, svc, guard))
	},
	"QUIC": func(t *testing.T, svc *SDNService, bundle *testutil.TestTLSBundle) grpc.ClientConnInterface {
		handler, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICSDNService(svc),
			WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICRequireAuth(true),
				quic.WithQUICPeerAuthenticator(newTestMTLSPeerAuthenticator(t, bundle.CAPool)))))
		require.NoError(t, err)
		return newPhase35QUICClient(t, handler, bundle).Connection()
	},
	"MCP": func(t *testing.T, svc *SDNService, bundle *testutil.TestTLSBundle) grpc.ClientConnInterface {
		config := mcp.DefaultConfig()
		config.PeerAuthenticator = newTestMTLSPeerAuthenticator(t, bundle.CAPool)
		server := newMCPTestServer(t, NewMCPServiceProvider(&MCPServiceProviderConfig{SDNService: svc}), config, bundle.ServerTLSConfig())
		return connectMCP(t, server, platform.WithTLSConfig(bundle.ClientTLSConfig())).Connection()
	},
}

func topologyUser(role string) *storedUsersIAM {
	return &storedUsersIAM{users: []*sdkiam.User{{
		ID: "7301", TenantID: "system", Username: "operator", Email: "operator@example.test",
		Lifecycle: "active", Roles: []string{role},
	}}}
}

// The wildcard grant of a system tenant's certificate does not read every
// tenant's network: the certificate's stored user needs sdn:read.
func TestNetworkTopology_SystemCertificateOverEveryTransport(t *testing.T) {
	for name, connect := range topologyCertificateTransports {
		for caller, tc := range map[string]struct {
			tenant, email, role string
			hosts               int
			denied              bool
		}{
			"user with sdn:read":        {tenant: "system", role: "net-reader", hosts: 2},
			"email with sdn:read":       {tenant: "system", email: "operator@example.test", role: "net-reader", hosts: 2},
			"user without sdn:read":     {tenant: "system", role: "auditor", denied: true},
			"email without sdn:read":    {tenant: "system", email: "operator@example.test", role: "auditor", denied: true},
			"email that is a user name": {tenant: "system", email: "operator", role: "net-reader", denied: true},
			"another tenant":            {tenant: "tenant-a", role: "auditor", hosts: 2},
		} {
			t.Run(name+"/"+caller, func(t *testing.T) {
				svc := newTopologyParityService(t)
				src := svc.topologySource
				src.peers = topologyPeers()
				src.peers.iam = topologyUser(tc.role)
				svc.setTopologySource(src)
				client := sdksdn.NewClientFromGRPC(platformv1.NewSDNServiceClient(connect(t, svc, certificateBundle(t, tc.tenant, tc.email))))

				got, err := client.GetNetworkTopology(context.Background(), nil)
				if tc.denied {
					require.Error(t, err)
					assert.Contains(t, err.Error(), errWholeTopologyDenied.Error())
					assert.Nil(t, got)
					return
				}
				require.NoError(t, err)
				assert.Len(t, got.GetHosts(), tc.hosts)
				if tc.tenant != "system" {
					assertOnlyTenantPorts(t, got, tc.tenant)
				}
			})
		}
	}
}

func assertOnlyTenantPorts(t *testing.T, topology *platformv1.NetworkTopology, tenant string) {
	t.Helper()
	ports := 0
	for _, host := range topology.GetHosts() {
		for _, bridge := range host.GetBridges() {
			for _, port := range bridge.GetPorts() {
				ports++
				assert.Equal(t, tenant, port.GetTenantId())
			}
		}
	}
	assert.NotZero(t, ports, "the tenant's own ports are missing")
}

// legacyTokens validates every token without a grant, as the local validators
// do, and names the principal the IAM PEP decides.
type legacyTokens struct{ tenant, role string }

func (legacyTokens) ValidateToken(context.Context, string) (bool, error) { return true, nil }

func (l legacyTokens) ResolvePrincipal(context.Context, string) (*tokenPrincipal, error) {
	return &tokenPrincipal{Subject: "7301", TenantID: l.tenant, Roles: []string{l.role}}, nil
}

func (l legacyTokens) GetTokenClaims(context.Context, string) (map[string]interface{}, error) {
	return map[string]interface{}{"sub": "7301", "tenant_id": l.tenant, "roles": []string{l.role}}, nil
}

// A token without scopes, which the IAM PEP allowed sdn:read, gets the
// topology of the tenant the PEP decided in, and none when the PEP refuses it.
func TestNetworkTopology_LegacyTokenKeepsItsTenant(t *testing.T) {
	for name, connect := range map[string]func(*testing.T, *SDNService, legacyTokens) grpc.ClientConnInterface{
		"QUIC": func(t *testing.T, svc *SDNService, tokens legacyTokens) grpc.ClientConnInterface {
			var asked []*sdkiam.CheckRequest
			handler, err := NewQUICServiceHandler(logging.DefaultLogger(), WithQUICSDNService(svc),
				WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICRequireAuth(true), quic.WithQUICTokenValidator(tokens),
					quic.WithQUICAuthorizationChecker(&iamTokenAuthorizer{
						principals: tokens, pep: pepGrantingRole("net-reader", "sdn", "read", &asked),
					}))))
			require.NoError(t, err)
			return newPhase35QUICClient(t, handler, testutil.GenerateTestTLSBundle(t), platform.WithBearerToken("legacy")).Connection()
		},
		"MCP": func(t *testing.T, svc *SDNService, tokens legacyTokens) grpc.ClientConnInterface {
			var asked []*sdkiam.CheckRequest
			config := mcp.DefaultConfig()
			config.AuthManager = tokens
			config.PEPClient = pepGrantingRole("net-reader", "sdn", "read", &asked)
			return serveMCPConfig(t, NewMCPServiceProvider(&MCPServiceProviderConfig{SDNService: svc}), config).Connection()
		},
	} {
		t.Run(name, func(t *testing.T) {
			ask := func(tenant, role string) (*platformv1.NetworkTopology, error) {
				client := sdksdn.NewClientFromGRPC(platformv1.NewSDNServiceClient(connect(t, newTopologyParityService(t), legacyTokens{tenant, role})))
				return client.GetNetworkTopology(context.Background(), nil)
			}
			own, err := ask("tenant-a", "net-reader")
			require.NoError(t, err)
			assertOnlyTenantPorts(t, own, "tenant-a")
			assert.Empty(t, own.GetLinks())

			whole, err := ask("system", "net-reader")
			require.NoError(t, err)
			assert.Len(t, whole.GetHosts(), 2)
			assert.NotEmpty(t, whole.GetLinks())

			refused, err := ask("tenant-a", "auditor")
			require.Error(t, err)
			assert.Nil(t, refused)
		})
	}
}

// The same bodyless request for the second page has the same answer from both
// REST listeners, and that answer is the second page.
func TestNetworkTopology_BodylessPageOnBothRESTListeners(t *testing.T) {
	svc := newTopologyParityService(t)
	ask := func(register func(*mux.Router), query string) []byte {
		router := mux.NewRouter()
		register(router)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/sdn/topology"+query, nil)
		req.Header.Set("Authorization", "Bearer "+topologyToken)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		return rec.Body.Bytes()
	}
	decode := func(data []byte) *platformv1.GetNetworkTopologyResponse {
		resp := &platformv1.GetNetworkTopologyResponse{}
		require.NoError(t, protojson.Unmarshal(data, resp))
		return resp
	}
	daemonRoutes := daemonTopologyRoutes(t, svc, apirest.NewScopeGuard(iamRESTTokens{topologyToken: *topologyGrant("system")}, nil, nil))
	page := func(query string) *platformv1.GetNetworkTopologyResponse {
		fromDaemon := decode(ask(daemonRoutes, query))
		var envelope struct {
			Payload json.RawMessage `json:"payload"`
		}
		require.NoError(t, json.Unmarshal(ask(webserviceTopologyRoutes(t, svc, "system"), query), &envelope))
		fromWebservice := decode(envelope.Payload)
		assert.True(t, proto.Equal(fromDaemon, fromWebservice), "daemon %v\nwebservice %v", fromDaemon, fromWebservice)
		return fromWebservice
	}
	first := page("?pagination.page=1&pagination.pageSize=1").GetTopology().GetHosts()
	second := page("?pagination.page=2&pagination.pageSize=1").GetTopology().GetHosts()
	require.Len(t, first, 1)
	require.Len(t, second, 1)
	assert.NotEqual(t, first[0].GetId(), second[0].GetId())
}

// The MCP provider serves the topology read and says so when it has no SDN
// service.
func TestMCPServiceProvider_TopologyWithoutSDNService(t *testing.T) {
	resp, err := NewMCPServiceProvider(&MCPServiceProviderConfig{}).
		SDNGetNetworkTopology(context.Background(), &platformv1.GetNetworkTopologyRequest{})
	var missing mcp.ErrAppServiceNotConfigured
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "sdn", missing.Service)
	assert.Nil(t, resp)
}
