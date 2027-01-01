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

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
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
