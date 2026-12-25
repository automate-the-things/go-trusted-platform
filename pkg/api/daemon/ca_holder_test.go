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

//go:build codec_msgpack

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	restdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCAHolder_GetSet(t *testing.T) {
	var none *CAHolder
	assert.Nil(t, none.Get())
	assert.False(t, none.Initialized())

	holder := NewCAHolder(nil)
	assert.Nil(t, holder.Get())
	assert.False(t, holder.Initialized())

	notReady := &configurableMockCA{isInitialized: false}
	holder.Set(notReady)
	assert.Equal(t, notReady, holder.Get())
	assert.False(t, holder.Initialized())

	ca := lifecycleCA(t)
	holder.Set(ca)
	assert.Equal(t, ca, holder.Get())
	assert.True(t, holder.Initialized())
}

func TestCAHolder_Concurrent(t *testing.T) {
	holder := NewCAHolder(nil)
	ca := lifecycleCA(t)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if got := holder.Get(); got != nil && got != ca {
					t.Error("Get returned a CA nobody set")
				}
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			holder.Set(ca)
		}()
	}
	wg.Wait()
	assert.Equal(t, ca, holder.Get())
}

func caInfoOverREST(t *testing.T, server *RESTServer) (int, restapi.CAInfoResponse) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ca/info", nil)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)
	var resp restapi.CAInfoResponse
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	}
	return w.Code, resp
}

func TestCAHolder_SharedByGRPCAndREST(t *testing.T) {
	ctx := context.Background()
	config := DefaultConfig()
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)

	holder := NewCAHolder(nil)
	rec := &countingInitializer{}
	svc := NewCAGRPCService(nil, nil, nil).
		WithCAHolder(holder).
		WithCAInitializer(rec.init).
		WithTrustInstallPath(filepath.Join(t.TempDir(), "ca.crt"))
	server.SetCAHolder(holder, nil)
	assert.Equal(t, holder, svc.CAHolder())

	code, _ := caInfoOverREST(t, server)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	_, err = svc.GetCAInfo(ctx, &platformv1.GetCAInfoRequest{})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))

	ca := lifecycleCA(t)
	rec.ca = ca
	resp, err := svc.InitCA(ctx, &platformv1.InitCARequest{})
	require.NoError(t, err)
	assert.Equal(t, initCASwapMessage, resp.Status.Message)

	info, err := svc.GetCAInfo(ctx, &platformv1.GetCAInfoRequest{})
	require.NoError(t, err)
	assert.Equal(t, "lifecycle-ca", info.GetCaInfo().GetCommonName())
	assert.Equal(t, ca, holder.Get())

	code, restInfo := caInfoOverREST(t, server)
	require.Equal(t, http.StatusOK, code)
	assert.True(t, restInfo.IsInitialized)
	assert.Equal(t, "lifecycle-ca", restInfo.CommonName)

	assert.NotNil(t, svc.TrustAnchor())
}

// TestCAHolder_AuthFactorRoutesFollowTheHolder pins that the auth-factor
// routes are mounted on an empty holder (503) and reach the CA the holder
// holds once one is set, with no restart.
func TestCAHolder_AuthFactorRoutesFollowTheHolder(t *testing.T) {
	config := DefaultConfig()
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)

	holder := NewCAHolder(nil)
	server.SetCAHolder(holder, nil)

	issue := func() int {
		req := httptest.NewRequest(http.MethodPost,
			"/api/v1/users/user-abc/factors/mtls/issue-cert",
			strings.NewReader(`{"csr_pem":"not-a-pem"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)
		return w.Code
	}

	assert.Equal(t, http.StatusServiceUnavailable, issue())

	// With a CA the IAM PEP decides (#1987): no guard puts no principal on
	// the request, so issuance is refused even once a PEP allows.
	holder.Set(lifecycleCA(t))
	assert.Equal(t, http.StatusForbidden, issue())
	server.SetAuthFactorPEP(allowingAuthFactorPEP{})
	assert.Equal(t, http.StatusForbidden, issue())
}

// TestCAHolder_AuthFactorDirectoryIsWired pins that SetAuthFactorDirectory
// reaches the auth-factor handlers whether it is called before or after
// SetCAHolder: an administrator's request for another user of its tenant
// passes authorization (and then fails on its CSR, 400) only with the
// directory wired, and is refused with 403 without one.
func TestCAHolder_AuthFactorDirectoryIsWired(t *testing.T) {
	issue := func(server *RESTServer) int {
		req := httptest.NewRequest(http.MethodPost,
			"/api/v1/users/bob/factors/mtls/issue-cert",
			strings.NewReader(`{"csr_pem":"not-a-pem"}`))
		req.Header.Set("Content-Type", "application/json")
		caller := &platformtoken.AuthorizedContext{Subject: "carol", TenantID: "t1", Roles: []string{"admin"}}
		req = req.WithContext(context.WithValue(req.Context(), restCallerKey{}, caller))
		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)
		return w.Code
	}
	newServer := func(t *testing.T) *RESTServer {
		config := DefaultConfig()
		service, err := NewService(config)
		require.NoError(t, err)
		server, err := NewRESTServer(config, service, slog.Default())
		require.NoError(t, err)
		server.SetAuthFactorPEP(allowingAuthFactorPEP{})
		return server
	}

	t.Run("no directory", func(t *testing.T) {
		server := newServer(t)
		server.SetCAHolder(NewCAHolder(lifecycleCA(t)), nil)
		assert.Equal(t, http.StatusForbidden, issue(server))
	})
	t.Run("directory before the holder", func(t *testing.T) {
		server := newServer(t)
		dir := &tenantDirectory{}
		server.SetAuthFactorDirectory(dir)
		server.SetCAHolder(NewCAHolder(lifecycleCA(t)), nil)
		assert.Equal(t, http.StatusBadRequest, issue(server))
		assert.Equal(t, 1, dir.lookups)
	})
	t.Run("directory after the holder", func(t *testing.T) {
		server := newServer(t)
		server.SetCAHolder(NewCAHolder(lifecycleCA(t)), nil)
		require.Equal(t, http.StatusForbidden, issue(server))
		dir := &tenantDirectory{}
		server.SetAuthFactorDirectory(dir)
		assert.Equal(t, http.StatusBadRequest, issue(server))
		assert.Equal(t, 1, dir.lookups)
	})
}

// idRoleStorage is the capped embedded role storage with roles also stored
// under their ids, so GetRole finds them.
type idRoleStorage struct{ cappedRoleStorage }

func (s *idRoleStorage) GetRole(ctx context.Context, tenantID, roleID string) (*qbiam.Role, error) {
	if s.err != nil {
		return nil, s.err
	}
	for _, name := range s.roles {
		if "id-"+name == roleID {
			return s.GetRoleByName(ctx, tenantID, name)
		}
	}
	return nil, qbiam.ErrRoleNotFound
}

// idMissRoleStorage finds no role by id, so its err is the by-name lookup's.
type idMissRoleStorage struct{ cappedRoleStorage }

func (*idMissRoleStorage) GetRole(context.Context, string, string) (*qbiam.Role, error) {
	return nil, qbiam.ErrRoleNotFound
}

// embeddedRoleDirectory is the auth-factor directory wired over an embedded
// identity store holding names, of which the role list answers the first 100.
func embeddedRoleDirectory(names []string, err error) restapi.AuthFactorDirectory {
	store := qbiam.NewIdentityStore(qbiam.IdentityStoreOptions{
		RoleStorage: &idRoleStorage{cappedRoleStorage{roles: names, err: err}},
	})
	return authFactorDirectory(&tenantDirectory{}, staticRoleStore{store: store})
}

// The auth-factor directory looks roles up on the embedded identity store,
// past the first 100 its role list answers, and is the plain directory on a
// remote backend (#3333).
func TestAuthFactorDirectory_EmbeddedRoleLookup(t *testing.T) {
	names := make([]string, 0, 151)
	for i := range 150 {
		names = append(names, fmt.Sprintf("filler-%d", i))
	}
	names = append(names, "ops")

	t.Run("no embedded store: the plain directory", func(t *testing.T) {
		dir := &tenantDirectory{}
		got := authFactorDirectory(dir, nil)
		assert.Same(t, dir, got)
		_, finds := got.(restapi.AuthFactorRoleFinder)
		assert.False(t, finds)
		assert.Nil(t, authFactorDirectory(nil, staticRoleStore{}))
	})

	finder, ok := embeddedRoleDirectory(names, nil).(restapi.AuthFactorRoleFinder)
	require.True(t, ok, "the embedded store gives a direct lookup")
	for _, value := range []string{"ops", "id-ops"} {
		t.Run("a role past the first 100 by "+value, func(t *testing.T) {
			roles, err := finder.FindRoles(context.Background(), "t1", value)
			require.NoError(t, err)
			require.Len(t, roles, 1, "found once by id or by name")
			assert.Equal(t, sdkiam.Role{ID: "id-ops", Name: "ops", TenantID: "t1"}, roles[0])
		})
	}
	t.Run("no such role", func(t *testing.T) {
		roles, err := finder.FindRoles(context.Background(), "t1", "ghost")
		require.NoError(t, err)
		assert.Empty(t, roles)
		roles, err = finder.FindRoles(context.Background(), "t1", "")
		require.NoError(t, err)
		assert.Empty(t, roles)
	})
	t.Run("a store fault", func(t *testing.T) {
		unavailable := errors.New("iam unavailable")
		faulty := embeddedRoleDirectory(names, unavailable).(restapi.AuthFactorRoleFinder)
		_, err := faulty.FindRoles(context.Background(), "t1", "ops")
		require.ErrorIs(t, err, unavailable)
		require.ErrorContains(t, err, `find role "ops" of tenant "t1" by id`)
		byName := authFactorDirectory(&tenantDirectory{}, staticRoleStore{store: qbiam.NewIdentityStore(qbiam.IdentityStoreOptions{
			RoleStorage: &idMissRoleStorage{cappedRoleStorage{err: unavailable}},
		})}).(restapi.AuthFactorRoleFinder)
		_, err = byName.FindRoles(context.Background(), "t1", "ops")
		require.ErrorIs(t, err, unavailable)
		require.ErrorContains(t, err, `find role "ops" of tenant "t1" by name`)
		noStore := errors.New("no store")
		failing := authFactorDirectory(&tenantDirectory{}, failingRoleStore{err: noStore}).(restapi.AuthFactorRoleFinder)
		_, err = failing.FindRoles(context.Background(), "t1", "ops")
		require.ErrorIs(t, err, noStore)
		require.ErrorContains(t, err, `find role "ops" of tenant "t1"`)
		missing := authFactorDirectory(&tenantDirectory{}, staticRoleStore{}).(restapi.AuthFactorRoleFinder)
		_, err = missing.FindRoles(context.Background(), "t1", "ops")
		require.ErrorContains(t, err, "identity store is not available")
	})
	t.Run("a custom role named admin past the first 100 is refused through the route", func(t *testing.T) {
		config := DefaultConfig()
		service, err := NewService(config)
		require.NoError(t, err)
		server, err := NewRESTServer(config, service, slog.Default())
		require.NoError(t, err)
		server.SetAuthFactorPEP(allowingAuthFactorPEP{})
		server.SetCAHolder(NewCAHolder(lifecycleCA(t)), nil)
		server.SetAuthFactorDirectory(embeddedRoleDirectory(append(names, "admin"), nil))
		req := httptest.NewRequest(http.MethodPost,
			"/api/v1/users/bob/factors/mtls/issue-cert",
			strings.NewReader(`{"csr_pem":"not-a-pem"}`))
		req.Header.Set("Content-Type", "application/json")
		caller := &platformtoken.AuthorizedContext{Subject: "carol", TenantID: "t1", Roles: []string{"admin"}}
		req = req.WithContext(context.WithValue(req.Context(), restCallerKey{}, caller))
		w := httptest.NewRecorder()
		server.router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusForbidden, w.Code, "the listing alone shows only r-admin; the lookup sees the custom admin")
	})
}

// tenantDirectory is an auth-factor IAM directory that holds every asked
// user in the asked tenant and lists the system admin role.
type tenantDirectory struct{ lookups int }

func (d *tenantDirectory) GetUser(_ context.Context, tenantID, userID string) (*sdkiam.User, error) {
	d.lookups++
	return &sdkiam.User{ID: userID, TenantID: tenantID}, nil
}

func (d *tenantDirectory) ListRoles(context.Context, string, *sdkiam.ListRolesRequest) (*sdkiam.ListRolesResponse, error) {
	return &sdkiam.ListRolesResponse{Roles: []sdkiam.Role{{ID: "r-admin", Name: "admin", IsSystem: true}}}, nil
}

// allowingAuthFactorPEP is an IAM PEP that allows every check.
type allowingAuthFactorPEP struct{}

func (allowingAuthFactorPEP) Check(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	return &sdkiam.CheckResponse{Allowed: true}, nil
}

// TestAuthFactorPrincipal_ReadsTheGuardCaller pins the resolver the daemon
// hands the auth-factor handlers: it returns the caller restScopeAuthorization
// put on the request, and nothing without one.
func TestAuthFactorPrincipal_ReadsTheGuardCaller(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	_, ok := authFactorPrincipal(req)
	assert.False(t, ok, "no caller, no principal")

	caller := &platformtoken.AuthorizedContext{Subject: "alice", TenantID: "t1", Roles: []string{"user"}}
	req = req.WithContext(context.WithValue(req.Context(), restCallerKey{}, caller))
	principal, ok := authFactorPrincipal(req)
	require.True(t, ok)
	assert.Equal(t, restapi.AuthFactorPrincipal{Subject: "alice", TenantID: "t1", Roles: []string{"user"}}, principal)
	assert.Equal(t, "authfactor:enroll", authFactorEnrollScope)
}

func TestCAHolder_ServiceWithoutHolderKeepsItsCA(t *testing.T) {
	svc := NewCAGRPCService(nil, lifecycleCA(t), nil)
	assert.Nil(t, svc.CAHolder())
	info, err := svc.GetCAInfo(context.Background(), &platformv1.GetCAInfoRequest{})
	require.NoError(t, err)
	assert.Equal(t, "lifecycle-ca", info.GetCaInfo().GetCommonName())
}

func TestCAHolder_WithCAHolderSeedsAnEmptyHolder(t *testing.T) {
	ca := lifecycleCA(t)
	holder := NewCAHolder(nil)
	svc := NewCAGRPCService(nil, ca, nil).WithCAHolder(holder)
	assert.Equal(t, ca, holder.Get())
	info, err := svc.GetCAInfo(context.Background(), &platformv1.GetCAInfoRequest{})
	require.NoError(t, err)
	assert.Equal(t, "lifecycle-ca", info.GetCaInfo().GetCommonName())
}

// TestCAHolder_ServesAsAKTrustAndBootCA pins that device attestation and
// boot delivery can hold the CAHolder itself: they then read the CA InitCA
// brings up, and an empty holder answers ErrCANotInitialized.
func TestCAHolder_ServesAsAKTrustAndBootCA(t *testing.T) {
	var _ AKTrustAnchor = (*CAHolder)(nil)
	var _ BootCABundle = (*CAHolder)(nil)

	holder := NewCAHolder(nil)
	var notInit ErrCANotInitialized
	_, err := holder.TrustedRoot()
	assert.True(t, errors.As(err, &notInit), "TrustedRoot of an empty holder: %v", err)
	_, err = holder.TrustedIntermediate()
	assert.True(t, errors.As(err, &notInit), "TrustedIntermediate of an empty holder: %v", err)
	_, err = holder.CABundle()
	assert.True(t, errors.As(err, &notInit), "CABundle of an empty holder: %v", err)

	follows := func(ca interface {
		AKTrustAnchor
		BootCABundle
	}) {
		t.Helper()
		wantRoot, wantRootErr := ca.TrustedRoot()
		gotRoot, gotRootErr := holder.TrustedRoot()
		assert.Equal(t, wantRoot, gotRoot)
		assert.Equal(t, wantRootErr, gotRootErr)
		wantInt, wantIntErr := ca.TrustedIntermediate()
		gotInt, gotIntErr := holder.TrustedIntermediate()
		assert.Equal(t, wantInt, gotInt)
		assert.Equal(t, wantIntErr, gotIntErr)
		wantBundle, wantBundleErr := ca.CABundle()
		gotBundle, gotBundleErr := holder.CABundle()
		assert.Equal(t, wantBundle, gotBundle)
		assert.Equal(t, wantBundleErr, gotBundleErr)
	}

	first := lifecycleCA(t)
	holder.Set(first)
	follows(first)

	second := lifecycleCA(t)
	holder.Set(second)
	follows(second)
}

// TestDeviceGRPCService_EmptyHolderBootAnswersUnavailable pins that a boot
// service handed an empty CAHolder answers boot RPCs as one with no boot CA
// does: Unavailable, including when the boot service reaches the bundle.
func TestDeviceGRPCService_EmptyHolderBootAnswersUnavailable(t *testing.T) {
	ctx := context.Background()
	without := NewDeviceGRPCService(nil, nil, slog.Default())
	_, wantErr := without.BootDelivery(ctx, &platformv1.BootDeliveryRequest{})
	require.Equal(t, codes.Unavailable, status.Code(wantErr))

	svc := NewDeviceGRPCService(nil, nil, slog.Default(), WithDeviceBootCA(NewCAHolder(nil)))
	_, err := svc.BootDelivery(ctx, &platformv1.BootDeliveryRequest{})
	assert.Equal(t, status.Code(wantErr), status.Code(err))
	_, err = svc.BootCertificate(ctx, &platformv1.BootCertificateRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))

	_, bundleErr := NewCAHolder(nil).CABundle()
	mapped := svc.bootErrorToGRPC(restdevice.ErrBootUnavailable{Reason: "platform CA bundle unavailable", Cause: bundleErr})
	assert.Equal(t, codes.Unavailable, status.Code(mapped))
}
