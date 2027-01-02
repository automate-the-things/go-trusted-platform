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

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// bundleStore creates a bundle as the vTPM service does, without an emulator:
// the manifest records the tenant the call is bound to.
type bundleStore struct {
	*probingVTPMService
	t      *testing.T
	config *vtpm.Config
}

func (s *bundleStore) CreateBundle(ctx context.Context, _ *vtpm.CreateBundleOptions) (*vtpm.Bundle, error) {
	before := len(s.bound)
	s.probe(ctx)
	if len(s.bound) == before {
		return nil, vtpm.ErrTenantRequired{}
	}
	tenant := s.bound[before]
	id := "machine-" + tenant
	writeOwnedManifest(s.t, s.config.BundlePath(id), id, tenant, vtpm.BundleModePreAssigned)
	return s.GetBundle(ctx, id)
}

// machineFixture is the compute service over an orchestrator that takes a
// machine's bundle from the daemon's tenant-bound generator, the way the QEMU
// orchestrator does.
type machineFixture struct {
	orchestrator *grpcMockOrchestrator
	bundles      *bundleStore
	service      *ComputeGRPCService
}

func newMachineFixture(t *testing.T) *machineFixture {
	t.Helper()
	tenants := newVTPMTenantFixture(t)
	bundles := &bundleStore{
		probingVTPMService: tenants.inner,
		t:                  t,
		config:             &vtpm.Config{BaseDir: tenants.baseDir},
	}
	inner, err := vtpm.NewGenerator(nil, bundles, nil)
	require.NoError(t, err)
	generator := NewTenantVTPMGenerator(inner, callSystemTenant)

	orchestrator := newGRPCMockOrchestrator()
	orchestrator.createFunc = func(ctx context.Context, profile *entities.DeviceProfile) (*compute.Instance, error) {
		bundle, err := generator.GetByProfile(ctx, profile.ID)
		if errors.Is(err, vtpm.ErrProfileNotAssociated{ProfileID: profile.ID}) {
			bundle, err = generator.GenerateForProfile(ctx, profile, nil)
		}
		if err != nil {
			return nil, &compute.WrappedError{Msg: "failed to look up vTPM bundle for profile", Err: err}
		}
		instance := &compute.Instance{
			ID: profile.Name, Name: profile.Name, Type: compute.ComputeTypeVM, State: compute.StateStopped,
			Config: &compute.InstanceConfig{}, Metadata: map[string]string{"vtpm_bundle_id": bundle.ID},
		}
		orchestrator.instances[instance.ID] = instance
		return instance, nil
	}
	return &machineFixture{
		orchestrator: orchestrator,
		bundles:      bundles,
		service:      NewComputeGRPCService(logging.DefaultLogger(), orchestrator),
	}
}

// assertOwnBundle asserts that the machine uses a bundle that tenant owns and
// the other tenants do not find.
func (f *machineFixture) assertOwnBundle(t *testing.T, machine, tenant string) {
	t.Helper()
	instance := f.orchestrator.instances[machine]
	require.NotNil(t, instance, "the machine was created")
	id := instance.Metadata["vtpm_bundle_id"]
	assert.Equal(t, "machine-"+tenant, id)
	service := newTenantVTPMService(f.bundles, callSystemTenant)
	for _, other := range []string{vtpmTenantA, vtpmTenantB, callSystemTenant} {
		_, err := service.GetBundle(callerOf(other)["gRPC"], id)
		if other == tenant {
			assert.NoError(t, err)
			continue
		}
		assert.ErrorIs(t, err, vtpm.ErrBundleNotFound{ID: id}, other)
	}
}

func (f *machineFixture) assertNothingCreated(t *testing.T) {
	t.Helper()
	assert.Empty(t, f.orchestrator.instances)
	assert.Empty(t, f.bundles.bound, "no bundle was created")
}

// clientCAs issues client certificates of a tenant.
type clientCAs struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newClientCAs(t *testing.T) *clientCAs {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &clientCAs{cert: cert, key: key, pool: pool}
}

func (c *clientCAs) issue(t *testing.T, units ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "operator", OrganizationalUnit: units},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, key.Public(), c.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// machineTokens admits every token, with the scope to create machines, in the
// tenant it names; empty is a token without a tenant.
type machineTokens string

func (tenant machineTokens) AuthorizeToken(context.Context, string, string, string, string, string) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{Subject: "operator", TenantID: string(tenant), Scopes: []string{"vm:write"}}, nil
}

// TestCreateVM_REST_BundleIsTheCallersTenants creates a machine with a TPM over
// the daemon's REST routes behind their real guard.
func TestCreateVM_REST_BundleIsTheCallersTenants(t *testing.T) {
	f := newMachineFixture(t)
	ca := newClientCAs(t)
	create := func(name string, tokens restapi.TokenAuthorizer, attach func(*http.Request)) *httptest.ResponseRecorder {
		guard := restapi.NewScopeGuard(tokens, newTestMTLSPeerAuthenticator(t, ca.pool), slog.Default())
		router := mux.NewRouter()
		restapi.NewComputeHandlers(f.service, guard, slog.Default()).RegisterRoutes(router)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/compute/vms", strings.NewReader(`{"config":{"name":"`+name+`"}}`))
		// The tenant of a caller is what its credential says, not its request.
		req.Header.Set("X-Tenant-ID", callSystemTenant)
		attach(req)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	verified := func(cert *x509.Certificate) func(*http.Request) {
		return func(req *http.Request) {
			req.TLS = &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{cert},
				VerifiedChains:   [][]*x509.Certificate{{cert, ca.cert}},
			}
		}
	}
	nothing := func(*http.Request) {}

	refused := []struct {
		name   string
		tokens restapi.TokenAuthorizer
		attach func(*http.Request)
		want   int
	}{
		{"no credential", nil, nothing, http.StatusUnauthorized},
		{"a certificate that was not verified", nil, func(req *http.Request) {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{ca.issue(t, vtpmTenantA)}}
		}, http.StatusUnauthorized},
		{"a token without a tenant", machineTokens(""), withBMCBearer, http.StatusForbidden},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			rec := create("refused", tc.tokens, tc.attach)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			f.assertNothingCreated(t)
		})
	}

	admitted := []struct {
		name, tenant string
		tokens       restapi.TokenAuthorizer
		attach       func(*http.Request)
	}{
		{"cert-a", vtpmTenantA, nil, verified(ca.issue(t, vtpmTenantA))},
		{"cert-b", vtpmTenantB, nil, verified(ca.issue(t, vtpmTenantB))},
		{"cert-system", callSystemTenant, nil, verified(ca.issue(t, callSystemTenant))},
		{"token-a", vtpmTenantA, machineTokens(vtpmTenantA), withBMCBearer},
		{"token-b", vtpmTenantB, machineTokens(vtpmTenantB), withBMCBearer},
	}
	for _, tc := range admitted {
		t.Run(tc.name, func(t *testing.T) {
			rec := create(tc.name, tc.tokens, tc.attach)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			f.assertOwnBundle(t, tc.name, tc.tenant)
		})
	}
}

// machineCreate creates a machine as the caller of ctx, or of tenant where the
// transport authenticates the caller itself, and returns the answer's code.
type machineCreate func(t *testing.T, ctx context.Context, tenant, name string) codes.Code

// creates returns every call outside REST that creates a machine. A container
// create counts, because a VM orchestrator serves it too.
func (f *machineFixture) creates() map[string]machineCreate {
	quicHandler := newTestQUICServiceHandler(logging.DefaultLogger())
	quicHandler.SetComputeGRPCService(f.service)
	overQUIC := func(t *testing.T, ctx context.Context, opcode byte, req any) codes.Code {
		t.Helper()
		payload, err := quicwire.EncodePayload(req)
		require.NoError(t, err)
		resp := quicHandler.handleVMServiceOperation(ctx, &quicwire.Request{
			Opcode: quicwire.OpVMExtendedCategory, Payload: append([]byte{opcode}, payload...),
		})
		switch resp.Status {
		case quicwire.StatusOK:
			return codes.OK
		case quicwire.StatusPermissionDenied:
			return codes.PermissionDenied
		}
		return codes.Unknown
	}
	provider := NewMCPServiceProvider(&MCPServiceProviderConfig{ComputeOrchestrator: f.orchestrator})
	overMCP := func(t *testing.T, tenant, scope, tool string, args map[string]any) codes.Code {
		t.Helper()
		resp, _ := callMCPToolAs(t, provider, scope, tenant, tool, args)
		if resp.Error == nil {
			return codes.OK
		}
		if resp.Error.Code == mcpwire.PermissionDenied {
			return codes.PermissionDenied
		}
		return codes.Unknown
	}
	vm := func(name string) *platformv1.CreateVMRequest {
		return &platformv1.CreateVMRequest{Config: &platformv1.VMConfig{Name: name}}
	}
	container := func(name string) *platformv1.CreateContainerRequest {
		return &platformv1.CreateContainerRequest{Config: &platformv1.ContainerConfig{Name: name, Image: "busybox"}}
	}
	return map[string]machineCreate{
		"gRPC VM": func(_ *testing.T, ctx context.Context, _, name string) codes.Code {
			_, err := f.service.CreateVM(ctx, vm(name))
			return status.Code(err)
		},
		"gRPC container": func(_ *testing.T, ctx context.Context, _, name string) codes.Code {
			_, err := f.service.CreateContainer(ctx, container(name))
			return status.Code(err)
		},
		"QUIC VM": func(t *testing.T, ctx context.Context, _, name string) codes.Code {
			return overQUIC(t, ctx, quicwire.OpVMCreate, vm(name))
		},
		"QUIC container": func(t *testing.T, ctx context.Context, _, name string) codes.Code {
			return overQUIC(t, ctx, quicwire.OpContainerCreate, container(name))
		},
		"MCP VM": func(t *testing.T, _ context.Context, tenant, name string) codes.Code {
			return overMCP(t, tenant, "vm:write", "vm_create", map[string]any{"config": map[string]any{"name": name}})
		},
		"MCP container": func(t *testing.T, _ context.Context, tenant, name string) codes.Code {
			return overMCP(t, tenant, "container:write", "container_create", map[string]any{"name": name, "image": "busybox"})
		},
	}
}

// TestCreateMachine_BundleIsTheCallersTenants: the same rule holds for every
// call outside REST that creates a machine.
func TestCreateMachine_BundleIsTheCallersTenants(t *testing.T) {
	f := newMachineFixture(t)
	creates := f.creates()
	for call, create := range creates {
		transport, _, _ := strings.Cut(call, " ")
		t.Run(call+" without a tenant", func(t *testing.T) {
			assert.Equal(t, codes.PermissionDenied, create(t, callerOf("")[transport], "", "refused"))
			f.assertNothingCreated(t)
		})
	}
	for call, create := range creates {
		transport, _, _ := strings.Cut(call, " ")
		for _, tenant := range []string{vtpmTenantA, vtpmTenantB, callSystemTenant} {
			t.Run(call+" of "+tenant, func(t *testing.T) {
				machine := strings.ReplaceAll(strings.ToLower(call), " ", "-") + "-" + tenant
				require.Equal(t, codes.OK, create(t, callerOf(tenant)[transport], tenant, machine))
				f.assertOwnBundle(t, machine, tenant)
			})
		}
	}
	// The Unix socket carries the operator's peer credentials and no tenant.
	for _, call := range []string{"gRPC VM", "gRPC container"} {
		t.Run(call+" of the operator on the Unix socket", func(t *testing.T) {
			machine := strings.ReplaceAll(strings.ToLower(call), " ", "-") + "-operator"
			require.Equal(t, codes.OK, creates[call](t, operatorContext(), "", machine))
			f.assertOwnBundle(t, machine, callSystemTenant)
		})
	}
}
