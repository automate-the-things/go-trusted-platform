package daemon

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

const (
	templateTestTenant      = "template-tenant-a"
	templateTestOtherTenant = "template-tenant-b"
	templateTestID          = uint64(2602)
)

// templateTenantCase is one caller of create-profile-from-template and the
// answer it gets, as the gRPC code every transport maps from.
type templateTenantCase struct {
	callerTenant string
	// unverified is a caller with a token whose tenant is not known.
	unverified     bool
	templateTenant string
	destination    string
	// pep is the IAM decision point; nil allows both test tenants.
	pep  permissionDecider
	want codes.Code
}

// templateTestPEP allows device:write in the tenants of allow, to a subject of
// the operating tenant that names itself.
type templateTestPEP struct {
	allow []string
	err   error
}

func (p templateTestPEP) Check(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	if p.err != nil {
		return nil, p.err
	}
	allowed := req.Subject.ID == "admin-1" && req.Subject.TenantID == testOperatingTenant &&
		slices.Equal(req.Subject.Roles, []string{"admin"}) &&
		req.Resource == "device" && req.Action == "write" && slices.Contains(p.allow, req.TenantID)
	return &sdkiam.CheckResponse{Allowed: allowed}, nil
}

// allowEveryTenantPEP allows every request.
type allowEveryTenantPEP struct{}

func (allowEveryTenantPEP) Check(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	return &sdkiam.CheckResponse{Allowed: true}, nil
}

// templateTestPEPClient is a decision point as the MCP provider takes it.
type templateTestPEPClient struct {
	permissionDecider
	quicbaassdk.IAMPEPClient
}

func (c templateTestPEPClient) Check(ctx context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	return c.permissionDecider.Check(ctx, req)
}

func (c templateTenantCase) decider() permissionDecider {
	if c.pep != nil {
		return c.pep
	}
	return templateTestPEP{allow: []string{templateTestTenant, templateTestOtherTenant}}
}

// grant is the verified token of the case's caller.
func (c templateTenantCase) grant() *platformtoken.AuthorizedContext {
	return &platformtoken.AuthorizedContext{Subject: "admin-1", TenantID: c.callerTenant, Roles: []string{"admin"}}
}

var templateTenantCases = map[string]templateTenantCase{
	"own template":                  {callerTenant: templateTestTenant, templateTenant: templateTestTenant, want: codes.OK},
	"another tenant's template":     {callerTenant: templateTestTenant, templateTenant: templateTestOtherTenant, want: codes.NotFound},
	"another tenant as destination": {callerTenant: templateTestTenant, templateTenant: templateTestTenant, destination: templateTestOtherTenant, want: codes.PermissionDenied},
	"system tenant":                 {callerTenant: testOperatingTenant, templateTenant: templateTestTenant, destination: templateTestOtherTenant, want: codes.OK},
	"system tenant, no permission":  {callerTenant: testOperatingTenant, templateTenant: templateTestTenant, pep: templateTestPEP{}, want: codes.NotFound},
	"system tenant, no permission in the destination": {
		callerTenant: testOperatingTenant, templateTenant: templateTestTenant, destination: templateTestOtherTenant,
		pep: templateTestPEP{allow: []string{templateTestTenant}}, want: codes.PermissionDenied,
	},
	"system tenant, check fails": {callerTenant: testOperatingTenant, templateTenant: templateTestTenant, pep: templateTestPEP{err: errors.New("template not found")}, want: codes.Unavailable},
	"token without a tenant":     {want: codes.NotFound},
	"unverified token":           {unverified: true, want: codes.NotFound},
}

// storeTenantTemplate stores a template of tenantID in new services.
func storeTenantTemplate(t *testing.T, tenantID string) realTemplateServices {
	t.Helper()
	svcs := newRealTemplateServices(t)
	require.NoError(t, svcs.templates.Save(context.Background(), &entities.DeviceTemplate{
		ID: templateTestID, TenantID: tenantID, Name: "bare-metal", Role: entities.DeviceRoleWorker,
		BMC: &entities.BMCConfig{
			Address: "bmc.example.com", Port: 443, Username: "operator", Password: "bmc-test-value",
			Protocol: entities.BMCProtocolRedfish,
		},
	}))
	return svcs
}

// asLocalOperator makes ctx the context of the daemon's own account on the Unix
// socket: a caller without a token whom the peer credentials admit.
func asLocalOperator(ctx context.Context) context.Context {
	return peercred.ContextWithUnixCredentials(ctx, peercred.UnixCredentials{UID: uint32(os.Geteuid())})
}

// localOperatorContext is a new context of the local operator.
func localOperatorContext() context.Context { return asLocalOperator(context.Background()) }

// localOperatorDeviceServer serves every template request as the local
// operator, whose peer credentials the daemon's listener binds.
type localOperatorDeviceServer struct {
	platformv1.DeviceServiceServer
}

func (s localOperatorDeviceServer) CreateTemplate(ctx context.Context, req *platformv1.DeviceTemplateCreateRequest) (*platformv1.DeviceTemplateCreateResponse, error) {
	return s.DeviceServiceServer.CreateTemplate(asLocalOperator(ctx), req)
}

func (s localOperatorDeviceServer) GetTemplate(ctx context.Context, req *platformv1.DeviceTemplateGetRequest) (*platformv1.DeviceTemplateGetResponse, error) {
	return s.DeviceServiceServer.GetTemplate(asLocalOperator(ctx), req)
}

func (s localOperatorDeviceServer) ListTemplates(ctx context.Context, req *platformv1.DeviceTemplateListRequest) (*platformv1.DeviceTemplateListResponse, error) {
	return s.DeviceServiceServer.ListTemplates(asLocalOperator(ctx), req)
}

func (s localOperatorDeviceServer) UpdateTemplate(ctx context.Context, req *platformv1.DeviceTemplateUpdateRequest) (*platformv1.DeviceTemplateUpdateResponse, error) {
	return s.DeviceServiceServer.UpdateTemplate(asLocalOperator(ctx), req)
}

func (s localOperatorDeviceServer) DeleteTemplate(ctx context.Context, req *platformv1.DeviceTemplateDeleteRequest) (*platformv1.DeviceTemplateDeleteResponse, error) {
	return s.DeviceServiceServer.DeleteTemplate(asLocalOperator(ctx), req)
}

func (s localOperatorDeviceServer) CreateProfileFromTemplate(ctx context.Context, req *platformv1.CreateProfileFromTemplateRequest) (*platformv1.CreateProfileResponse, error) {
	return s.DeviceServiceServer.CreateProfileFromTemplate(asLocalOperator(ctx), req)
}

func (c templateTenantCase) request() *platformv1.CreateProfileFromTemplateRequest {
	return &platformv1.CreateProfileFromTemplateRequest{
		TemplateId: templateTestID,
		Overrides:  &platformv1.DeviceProfile{Name: "node-01", TenantId: c.destination},
	}
}

// assertStored verifies a refusal stored nothing and a created profile kept
// the BMC password its reply left out.
func (c templateTenantCase) assertStored(t *testing.T, svcs realTemplateServices, id uint64) {
	t.Helper()
	ctx := context.Background()
	if c.want != codes.OK {
		count, err := svcs.profiles.Count(ctx)
		require.NoError(t, err)
		assert.Zero(t, count, "a refused create stores nothing")
		return
	}
	stored, err := svcs.profiles.Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, stored.BMC)
	assert.Equal(t, "bmc-test-value", stored.BMC.Password)
}

func TestCreateProfileFromTemplate_CallerTenant_GRPC(t *testing.T) {
	for name, tt := range templateTenantCases {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			svc := NewDeviceGRPCService(nil, svcs.profiles, logging.DefaultLogger().Slog(),
				WithDeviceTemplateService(svcs.templates), WithDeviceSystemTenant(testOperatingTenant, tt.decider()))
			ctx := grpcapi.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = grpcapi.ContextWithAuthorizedContext(ctx, tt.grant())
			}

			resp, err := svc.CreateProfileFromTemplate(ctx, tt.request())
			require.Equal(t, tt.want, status.Code(err), "%v", err)
			if err == nil {
				require.NotNil(t, resp.GetProfile().GetBmc())
				assert.Equal(t, "bmc.example.com", resp.GetProfile().GetBmc().GetAddress())
				assert.Empty(t, resp.GetProfile().GetBmc().GetPassword())
			}
			tt.assertStored(t, svcs, resp.GetProfile().GetId())
		})
	}
}

func TestCreateProfileFromTemplate_CallerTenant_QUIC(t *testing.T) {
	statuses := map[codes.Code]byte{
		codes.OK:               quicwire.StatusOK,
		codes.NotFound:         quicwire.StatusNotFound,
		codes.PermissionDenied: quicwire.StatusPermissionDenied,
		codes.Unavailable:      quicwire.StatusUnavailable,
	}
	for name, tt := range templateTenantCases {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()))
			handler.SetDeviceProfileService(svcs.profiles)
			handler.SetDeviceTemplateService(svcs.templates)
			handler.SetDeviceSystemTenant(testOperatingTenant, tt.decider())
			ctx := quic.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = quic.ContextWithAuthorizedContext(ctx, tt.grant())
			}
			payload, err := quicwire.EncodePayload(tt.request())
			require.NoError(t, err)

			resp := handler.handleDeviceProfileFromTemplate(ctx, payload)
			require.Equal(t, statuses[tt.want], resp.Status, "%s", resp.Payload)
			var created platformv1.CreateProfileResponse
			if tt.want == codes.OK {
				require.NoError(t, quicwire.DecodePayload(resp.Payload, &created))
				require.NotNil(t, created.GetProfile().GetBmc())
				assert.Empty(t, created.GetProfile().GetBmc().GetPassword())
			}
			tt.assertStored(t, svcs, created.GetProfile().GetId())
		})
	}
}

// TestCreateProfileFromTemplate_LocalToken_QUIC verifies a token without scope
// claims keeps its tenant up to the handler: the whole middleware serves its
// caller the templates of the own tenant and of no other.
func TestCreateProfileFromTemplate_LocalToken_QUIC(t *testing.T) {
	for name, tt := range map[string]struct {
		templateTenant string
		want           byte
	}{
		"own template":              {templateTestTenant, quicwire.StatusOK},
		"another tenant's template": {templateTestOtherTenant, quicwire.StatusNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			config := failClosedConfig()
			config.App = remoteQuicBaaSApp()
			config.PlatformJWTVerifier = alwaysValidJWTVerifier{claims: jwt.TokenClaims{
				UserIDStr: "42", TenantID: templateTestTenant, Roles: []string{"operator"},
			}}
			middleware, _, err := selectQUICAuth(config, nil,
				templateTestPEPClient{permissionDecider: allowEveryTenantPEP{}}, nil, logging.DefaultLogger())
			require.NoError(t, err)
			handler := newTestQUICServiceHandler(logging.DefaultLogger(),
				WithQUICAuthMiddleware(middleware), WithQUICDeviceService(newMockDeviceService()))
			handler.SetDeviceProfileService(svcs.profiles)
			handler.SetDeviceTemplateService(svcs.templates)
			handler.SetDeviceSystemTenant(testOperatingTenant, allowEveryTenantPEP{})

			req := encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory,
				quicwire.DeviceSubProfileFromTemplate, templateTenantCase{}.request())
			req.Token = "jwt"
			resp := handler.HandleRequest(context.Background(), req)
			require.Equal(t, tt.want, resp.Status, "%s", resp.Payload)

			count, err := svcs.profiles.Count(context.Background())
			require.NoError(t, err)
			if tt.want != quicwire.StatusOK {
				assert.Zero(t, count, "a refused create stores nothing")
				return
			}
			assert.EqualValues(t, 1, count)
		})
	}
}

// TestCreateTemplate_CallerTenant verifies every daemon transport stores a
// template that names no tenant under the caller's, and refuses one that names
// another tenant.
func TestCreateTemplate_CallerTenant(t *testing.T) {
	grant := templateTenantCase{callerTenant: templateTestTenant}.grant()
	statuses := map[codes.Code]byte{codes.OK: quicwire.StatusOK, codes.PermissionDenied: quicwire.StatusPermissionDenied}
	creates := map[string]func(t *testing.T, svcs realTemplateServices, tenantID string, want codes.Code){
		"gRPC": func(t *testing.T, svcs realTemplateServices, tenantID string, want codes.Code) {
			svc := NewDeviceGRPCService(nil, svcs.profiles, logging.DefaultLogger().Slog(), WithDeviceTemplateService(svcs.templates))
			ctx := grpcapi.ContextWithAuthorizedContext(grpcapi.ContextWithToken(context.Background(), "tok"), grant)
			_, err := svc.CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{
				Template: &platformv1.DeviceTemplate{Id: templateTestID, Name: "edge", TenantId: tenantID}})
			require.Equal(t, want, status.Code(err), "%v", err)
		},
		"QUIC": func(t *testing.T, svcs realTemplateServices, tenantID string, want codes.Code) {
			handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()),
				WithQUICDeviceProfileService(svcs.profiles), WithQUICDeviceTemplateService(svcs.templates))
			ctx := quic.ContextWithAuthorizedContext(quic.ContextWithToken(context.Background(), "tok"), grant)
			req := encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubTemplateCreate,
				&platformv1.DeviceTemplateCreateRequest{
					Template: &platformv1.DeviceTemplate{Id: templateTestID, Name: "edge", TenantId: tenantID}})
			resp, handled := handler.handleDeviceProfileCategorySub(ctx, req)
			require.True(t, handled)
			require.Equal(t, statuses[want], resp.Status, "%s", resp.Payload)
		},
		"MCP": func(t *testing.T, svcs realTemplateServices, tenantID string, want codes.Code) {
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{DeviceTemplateService: svcs.templates})
			ctx := mcp.ContextWithAuthorizedContext(mcp.ContextWithToken(context.Background(), "tok"), grant)
			_, err := provider.DeviceTemplateCreate(ctx,
				&entities.DeviceTemplate{ID: templateTestID, Name: "edge", TenantID: tenantID})
			require.Equal(t, want, status.Code(err), "%v", err)
		},
	}
	for transport, create := range creates {
		for named, want := range map[string]codes.Code{
			"": codes.OK, templateTestTenant: codes.OK, templateTestOtherTenant: codes.PermissionDenied,
		} {
			t.Run(transport+"/names "+strconv.Quote(named), func(t *testing.T) {
				svcs := newRealTemplateServices(t)
				create(t, svcs, named, want)
				if want != codes.OK {
					count, err := svcs.templates.Count(context.Background())
					require.NoError(t, err)
					assert.Zero(t, count, "a refused create stores nothing")
					return
				}
				stored, err := svcs.templates.Get(context.Background(), templateTestID)
				require.NoError(t, err)
				assert.Equal(t, templateTestTenant, stored.TenantID)
			})
		}
	}
}

func TestCreateProfileFromTemplate_CallerTenant_MCP(t *testing.T) {
	for name, tt := range templateTenantCases {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
				DeviceTemplateService: svcs.templates,
				DeviceProfileService:  svcs.profiles,
				PlatformTenantID:      testOperatingTenant,
				PEPClient:             templateTestPEPClient{permissionDecider: tt.decider()},
			})
			ctx := mcp.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = mcp.ContextWithAuthorizedContext(ctx, tt.grant())
			}

			profile, err := provider.DeviceProfileFromTemplate(ctx, templateTestID,
				&entities.DeviceProfile{Name: "node-01", TenantID: tt.destination})
			require.Equal(t, tt.want, status.Code(err), "%v", err)
			var id uint64
			if err == nil {
				require.NotNil(t, profile.BMC)
				assert.Empty(t, profile.BMC.Password)
				id = profile.ID
			}
			tt.assertStored(t, svcs, id)
		})
	}
}

// TestTemplateCaller_WebSession verifies the daemon REST routes hold a web
// caller to the tenant of its token.
func TestTemplateCaller_WebSession(t *testing.T) {
	pep := templateTestPEP{allow: []string{templateTestTenant}}
	tests := map[string]struct {
		caller, requested, system string
		admitted                  bool
	}{
		"own tenant":                      {templateTestTenant, templateTestTenant, testOperatingTenant, true},
		"another tenant":                  {templateTestTenant, templateTestOtherTenant, testOperatingTenant, false},
		"no tenant":                       {"", "", testOperatingTenant, false},
		"no tenant, no operating tenant":  {"", "", "", false},
		"operating tenant":                {testOperatingTenant, templateTestTenant, testOperatingTenant, true},
		"operating tenant, not permitted": {testOperatingTenant, templateTestOtherTenant, testOperatingTenant, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := webiam.SetAuthorizedContext(context.Background(), templateTenantCase{callerTenant: tt.caller}.grant())
			err := templateAuthorizer(pep, tt.system)(ctx, tt.requested)
			if tt.admitted {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, tenant.ErrTenantForbidden{Requested: tt.requested})
		})
	}
}

// TestTemplateAuthorizer_TenantAdminIsNotAskedAbout verifies a decision point
// that allows every request still admits no tenant's administrator to another
// tenant: it does not compare the two tenants itself.
func TestTemplateAuthorizer_TenantAdminIsNotAskedAbout(t *testing.T) {
	ctx := webiam.SetAuthorizedContext(context.Background(), templateTenantCase{callerTenant: templateTestTenant}.grant())
	err := templateAuthorizer(allowEveryTenantPEP{}, testOperatingTenant)(ctx, templateTestOtherTenant)
	assert.ErrorIs(t, err, tenant.ErrTenantForbidden{Requested: templateTestOtherTenant})
}

// TestTemplateAuthorizer_NoDecisionPoint verifies the operating tenant is
// refused another tenant when nothing can decide.
func TestTemplateAuthorizer_NoDecisionPoint(t *testing.T) {
	ctx := webiam.SetAuthorizedContext(context.Background(), templateTenantCase{callerTenant: testOperatingTenant}.grant())
	err := templateAuthorizer(nil, testOperatingTenant)(ctx, templateTestTenant)
	assert.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
}

// TestTemplateAuthorizer_NoIdentity verifies a request without an identity is
// admitted by its Unix peer credentials only.
func TestTemplateAuthorizer_NoIdentity(t *testing.T) {
	authorize := templateAuthorizer(allowEveryTenantPEP{}, testOperatingTenant)
	assert.Equal(t, codes.PermissionDenied, status.Code(authorize(context.Background(), templateTestTenant)))

	peer := func(uid uint32) context.Context {
		return peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: uid})
	}
	assert.NoError(t, authorize(peer(0), templateTestTenant))
	assert.Equal(t, codes.PermissionDenied,
		status.Code(authorize(peer(uint32(os.Geteuid())+1), templateTestTenant)))
}
