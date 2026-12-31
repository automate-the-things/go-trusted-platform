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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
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
	sdkgrpc "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/grpc"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// certificateBundle is a TLS bundle whose client certificate, trusted by the
// server, names the user operator, or email when set, of tenant.
func certificateBundle(t *testing.T, tenant, email string) *testutil.TestTLSBundle {
	t.Helper()
	if email != "" {
		return subjectBundle(t, tenant, pkix.Name{CommonName: "somebody"}, []string{email}, nil)
	}
	return subjectBundle(t, tenant, pkix.Name{CommonName: "operator"}, nil, nil)
}

// subjectBundle is a TLS bundle whose client certificate, trusted by the
// server, has this subject and these alternative names in tenant.
func subjectBundle(t *testing.T, tenant string, subject pkix.Name, emails, dnsNames []string) *testutil.TestTLSBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	subject.OrganizationalUnit = []string{tenant}
	template := &x509.Certificate{
		SerialNumber:   big.NewInt(4),
		Subject:        subject,
		EmailAddresses: emails,
		DNSNames:       dnsNames,
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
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
// certificate the transport's own authenticator turns into a wildcard grant or,
// on gRPC, into an identity.
var topologyCertificateTransports = map[string]func(*testing.T, *SDNService, *testutil.TestTLSBundle) grpc.ClientConnInterface{
	"gRPC": func(t *testing.T, svc *SDNService, bundle *testutil.TestTLSBundle) grpc.ClientConnInterface {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		serveGRPCServices(t, lis, func(srv grpc.ServiceRegistrar) { platformv1.RegisterSDNServiceServer(srv, svc) },
			grpc.Creds(credentials.NewTLS(bundle.ServerTLSConfig())),
			grpc.UnaryInterceptor(MTLSUnaryInterceptor(&MTLSInterceptorConfig{
				Authenticator: newTestMTLSPeerAuthenticator(t, bundle.CAPool).authenticator,
			})))
		adapter, err := sdkgrpc.Connect(context.Background(), platform.NewOptions(
			platform.WithGRPCAddr(lis.Addr().String()), platform.WithTLSConfig(bundle.ClientTLSConfig())))
		return connection(t, adapter, err)
	},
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
		server := newMCPTestServer(t, NewMCPServiceProvider(&MCPServiceProviderConfig{SDNService: svc}), config, bundle.ServerTLSConfig(), logging.DefaultLogger())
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

// Only the common name or an e-mail SAN of a system tenant's certificate selects
// the stored user whose sdn:read gives the whole network. The mTLS adapter names
// a certificate without them by its subject serial number or its first DNS name:
// such a name is refused, also when a user with sdn:read has it.
func TestNetworkTopology_CertificateFieldThatNamesTheUser(t *testing.T) {
	for name, connect := range topologyCertificateTransports {
		for field, tc := range map[string]struct {
			subject          pkix.Name
			emails, dnsNames []string
			admitted         bool
		}{
			"common name":           {subject: pkix.Name{CommonName: "operator"}, admitted: true},
			"e-mail SAN":            {emails: []string{"operator@example.test"}, admitted: true},
			"subject serial number": {subject: pkix.Name{SerialNumber: "operator"}},
			"DNS name":              {dnsNames: []string{"operator"}},
		} {
			t.Run(name+"/"+field, func(t *testing.T) {
				svc := newTopologyParityService(t)
				src := svc.topologySource
				src.peers = topologyPeers()
				src.peers.iam = topologyUser("net-reader")
				svc.setTopologySource(src)
				bundle := subjectBundle(t, "system", tc.subject, tc.emails, tc.dnsNames)
				client := sdksdn.NewClientFromGRPC(platformv1.NewSDNServiceClient(connect(t, svc, bundle)))

				got, err := client.GetNetworkTopology(context.Background(), nil)
				if !tc.admitted {
					require.Error(t, err)
					assert.Contains(t, err.Error(), errWholeTopologyDenied.Error())
					assert.Nil(t, got)
					return
				}
				require.NoError(t, err)
				assert.Len(t, got.GetHosts(), 2)
			})
		}
	}
}

// A grant without a token whose connection has no verified certificate names no
// user, whatever its subject.
func TestLeafUserMatcher_WithoutACertificate(t *testing.T) {
	assert.Nil(t, leafUserMatcher(nil, "operator"))
	assert.Nil(t, leafUserMatcher(&x509.Certificate{}, ""), "an empty common name is no name")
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
// The IAM decision of a token without scopes is for the one permission that was
// asked: a caller allowed sdn:delete gets no topology, one allowed sdn:read does.
func TestGetNetworkTopology_DecisionForAnotherPermission(t *testing.T) {
	tokens := legacyTokens{"system", "net-operator"}
	for name, authorize := range map[string]func(t *testing.T, action string) context.Context{
		"QUIC": func(t *testing.T, action string) context.Context {
			var asked []*sdkiam.CheckRequest
			guard := quic.NewAuthMiddleware(quic.WithQUICRequireAuth(true), quic.WithQUICTokenValidator(tokens),
				quic.WithQUICAuthorizationChecker(&iamTokenAuthorizer{
					principals: tokens, pep: pepGrantingRole("net-operator", "sdn", action, &asked),
				}))
			req := &quicwire.Request{Opcode: quicwire.OpSDNGetTopology, Token: "legacy"}
			if action == "delete" {
				req.Opcode = quicwire.OpSDNDeleteFlow
			}
			ctx, refused := guard.GuardRequest(context.Background(), req)
			require.Nil(t, refused)
			return ctx
		},
		"MCP": func(t *testing.T, action string) context.Context {
			var asked []*sdkiam.CheckRequest
			checker := mcp.NewAuthorizationChecker(nil, tokens,
				mcp.WithPEPClient(pepGrantingRole("net-operator", "sdn", action, &asked)))
			tool := map[string]string{"read": "sdn_get_topology", "delete": "sdn_delete_flow"}[action]
			ctx, refused := checker.AuthorizeTool(context.Background(), tool, "legacy")
			require.Nil(t, refused)
			return ctx
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newTopologyParityService(t)
			whole, err := svc.GetNetworkTopology(authorize(t, "read"), &platformv1.GetNetworkTopologyRequest{})
			require.NoError(t, err)
			assert.Len(t, whole.GetTopology().GetHosts(), 2)

			refused, err := svc.GetNetworkTopology(authorize(t, "delete"), &platformv1.GetNetworkTopologyRequest{})
			assert.Equal(t, codes.PermissionDenied, status.Code(err))
			assert.Nil(t, refused)
		})
	}
}

// principalTokens are legacyTokens that also name their principal to the QUIC
// middleware, as the daemon's local validator does.
type principalTokens struct{ legacyTokens }

func (p principalTokens) TokenPrincipal(context.Context, string) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{Subject: "7301", TenantID: p.tenant, Roles: []string{p.role}}, nil
}

// A QUIC token without scopes whose validator names its principal has a grant
// on the context that holds no scope: the decision of the IAM PEP counts.
func TestGetNetworkTopology_QUICTokenThatNamesItsPrincipal(t *testing.T) {
	ask := func(t *testing.T, tenantID, action string, opcode uint8) (*platformv1.GetNetworkTopologyResponse, error) {
		t.Helper()
		var asked []*sdkiam.CheckRequest
		tokens := principalTokens{legacyTokens{tenantID, "net-operator"}}
		guard := quic.NewAuthMiddleware(quic.WithQUICRequireAuth(true), quic.WithQUICTokenValidator(tokens),
			quic.WithQUICAuthorizationChecker(&iamTokenAuthorizer{
				principals: tokens, pep: pepGrantingRole("net-operator", "sdn", action, &asked),
			}))
		ctx, refused := guard.GuardRequest(context.Background(), &quicwire.Request{Opcode: opcode, Token: "legacy"})
		require.Nil(t, refused)
		return newTopologyParityService(t).GetNetworkTopology(ctx, &platformv1.GetNetworkTopologyRequest{})
	}

	whole, err := ask(t, "system", "read", quicwire.OpSDNGetTopology)
	require.NoError(t, err)
	assert.Len(t, whole.GetTopology().GetHosts(), 2)
	assert.NotEmpty(t, whole.GetTopology().GetLinks())

	own, err := ask(t, "tenant-a", "read", quicwire.OpSDNGetTopology)
	require.NoError(t, err)
	assertOnlyTenantPorts(t, own.GetTopology(), "tenant-a")

	refused, err := ask(t, "system", "delete", quicwire.OpSDNDeleteFlow)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, refused)
}

// An MCP caller of a tenant that the IAM PEP allowed another permission gets
// no topology, not even its own part.
func TestGetNetworkTopology_MCPTenantDecisionForAnotherPermission(t *testing.T) {
	var asked []*sdkiam.CheckRequest
	checker := mcp.NewAuthorizationChecker(nil, legacyTokens{"tenant-a", "net-operator"},
		mcp.WithPEPClient(pepGrantingRole("net-operator", "sdn", "delete", &asked)))
	ctx, refused := checker.AuthorizeTool(context.Background(), "sdn_delete_flow", "legacy")
	require.Nil(t, refused)
	got, err := newTopologyParityService(t).GetNetworkTopology(ctx, &platformv1.GetNetworkTopologyRequest{})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, got)
}

// A query that does not parse is refused on both REST listeners: it is not
// served as the first page of a request without parameters.
func TestNetworkTopology_MalformedQueryOnBothRESTListeners(t *testing.T) {
	svc := newTopologyParityService(t)
	for name, register := range map[string]func(*mux.Router){
		"daemon":     daemonTopologyRoutes(t, svc, apirest.NewScopeGuard(iamRESTTokens{topologyToken: *topologyGrant("system")}, nil, nil)),
		"webservice": webserviceTopologyRoutes(t, svc, "system"),
	} {
		router := mux.NewRouter()
		register(router)
		for _, query := range []string{"pagination.page=%zz", "pagination.page=2;pagination.pageSize=1"} {
			t.Run(name+"/"+query, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "/api/v1/sdn/topology", nil)
				req.URL.RawQuery = query
				req.Header.Set("Authorization", "Bearer "+topologyToken)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			})
		}
	}
}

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
