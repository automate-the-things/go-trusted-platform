package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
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
	want           codes.Code
}

var templateTenantCases = map[string]templateTenantCase{
	"own template":                  {callerTenant: templateTestTenant, templateTenant: templateTestTenant, want: codes.OK},
	"another tenant's template":     {callerTenant: templateTestTenant, templateTenant: templateTestOtherTenant, want: codes.NotFound},
	"another tenant as destination": {callerTenant: templateTestTenant, templateTenant: templateTestTenant, destination: templateTestOtherTenant, want: codes.PermissionDenied},
	"system tenant":                 {callerTenant: testOperatingTenant, templateTenant: templateTestTenant, destination: templateTestOtherTenant, want: codes.OK},
	"token without a tenant":        {want: codes.NotFound},
	"unverified token":              {unverified: true, want: codes.NotFound},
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
				WithDeviceTemplateService(svcs.templates), WithDeviceSystemTenant(testOperatingTenant))
			ctx := grpcapi.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = grpcapi.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{TenantID: tt.callerTenant})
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
	}
	for name, tt := range templateTenantCases {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()))
			handler.SetDeviceProfileService(svcs.profiles)
			handler.SetDeviceTemplateService(svcs.templates)
			handler.SetDeviceSystemTenant(testOperatingTenant)
			ctx := quic.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = quic.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{TenantID: tt.callerTenant})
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

func TestCreateProfileFromTemplate_CallerTenant_MCP(t *testing.T) {
	for name, tt := range templateTenantCases {
		t.Run(name, func(t *testing.T) {
			svcs := storeTenantTemplate(t, tt.templateTenant)
			provider := NewMCPServiceProvider(&MCPServiceProviderConfig{
				DeviceTemplateService: svcs.templates,
				DeviceProfileService:  svcs.profiles,
				PlatformTenantID:      testOperatingTenant,
			})
			ctx := mcp.ContextWithToken(context.Background(), "tok")
			if !tt.unverified {
				ctx = mcp.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{TenantID: tt.callerTenant})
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
	caller := func(tenantID string) context.Context {
		return webiam.SetAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: tenantID})
	}
	own := templateCaller(caller(templateTestTenant), testOperatingTenant)
	assert.Equal(t, templateTestTenant, own.TenantID)
	assert.False(t, own.Unrestricted)
	assert.False(t, templateCaller(caller(""), testOperatingTenant).Unrestricted)
	assert.False(t, templateCaller(caller(""), "").Unrestricted)
	assert.True(t, templateCaller(caller(testOperatingTenant), testOperatingTenant).Unrestricted)
}
