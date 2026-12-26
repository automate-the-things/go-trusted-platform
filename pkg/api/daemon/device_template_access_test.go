package daemon

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// templateCall is one operation on the template templateTestID. For an update,
// tenantID is the tenant it names.
type templateCall struct{ op, tenantID string }

const (
	templateOpGet       = "get"
	templateOpList      = "list"
	templateOpUpdate    = "update"
	templateOpDelete    = "delete"
	templateOpToProfile = "create profile"
)

func (c templateCall) updated() *platformv1.DeviceTemplate {
	return &platformv1.DeviceTemplate{Id: templateTestID, Name: "renamed", TenantId: c.tenantID}
}

// templateTransports run a call as the case's caller and answer with the whole
// reply, or the error text, and its code.
var templateTransports = map[string]func(*testing.T, device.DeviceTemplateService, device.DeviceProfileService, templateTenantCase, templateCall) (string, codes.Code){
	"gRPC": callTemplateGRPC,
	"QUIC": callTemplateQUIC,
	"MCP":  callTemplateMCP,
}

func callTemplateGRPC(t *testing.T, templates device.DeviceTemplateService, profiles device.DeviceProfileService, tt templateTenantCase, call templateCall) (string, codes.Code) {
	t.Helper()
	svc := NewDeviceGRPCService(nil, profiles, logging.DefaultLogger().Slog(),
		WithDeviceTemplateService(templates), WithDeviceSystemTenant(testOperatingTenant, tt.decider()))
	ctx := grpcapi.ContextWithAuthorizedContext(grpcapi.ContextWithToken(context.Background(), "tok"), tt.grant())
	var resp proto.Message
	var err error
	switch call.op {
	case templateOpGet:
		resp, err = svc.GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: templateTestID})
	case templateOpList:
		resp, err = svc.ListTemplates(ctx, &platformv1.DeviceTemplateListRequest{})
	case templateOpUpdate:
		resp, err = svc.UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{Template: call.updated()})
	case templateOpDelete:
		resp, err = svc.DeleteTemplate(ctx, &platformv1.DeviceTemplateDeleteRequest{Id: templateTestID})
	case templateOpToProfile:
		resp, err = svc.CreateProfileFromTemplate(ctx, tt.request())
	}
	if err != nil {
		return err.Error(), status.Code(err)
	}
	reply, err := protojson.Marshal(resp)
	require.NoError(t, err)
	return string(reply), codes.OK
}

func callTemplateQUIC(t *testing.T, templates device.DeviceTemplateService, profiles device.DeviceProfileService, tt templateTenantCase, call templateCall) (string, codes.Code) {
	t.Helper()
	handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()))
	handler.SetDeviceProfileService(profiles)
	handler.SetDeviceTemplateService(templates)
	handler.SetDeviceSystemTenant(testOperatingTenant, tt.decider())
	ctx := quic.ContextWithAuthorizedContext(quic.ContextWithToken(context.Background(), "tok"), tt.grant())
	var req *quicwire.Request
	switch call.op {
	case templateOpGet:
		req = encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubTemplateGet,
			&platformv1.DeviceTemplateGetRequest{Id: templateTestID})
	case templateOpList:
		req = encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubTemplateList,
			&platformv1.DeviceTemplateListRequest{})
	case templateOpUpdate:
		req = encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubTemplateUpdate,
			&platformv1.DeviceTemplateUpdateRequest{Template: call.updated()})
	case templateOpDelete:
		req = encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubTemplateDelete,
			&platformv1.DeviceTemplateDeleteRequest{Id: templateTestID})
	case templateOpToProfile:
		req = encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubProfileFromTemplate, tt.request())
	}
	resp, handled := handler.handleDeviceProfileCategorySub(ctx, req)
	require.True(t, handled)
	code, known := map[byte]codes.Code{
		quicwire.StatusOK:               codes.OK,
		quicwire.StatusNotFound:         codes.NotFound,
		quicwire.StatusPermissionDenied: codes.PermissionDenied,
		quicwire.StatusUnavailable:      codes.Unavailable,
		quicwire.StatusInternalError:    codes.Internal,
	}[resp.Status]
	require.True(t, known, "status %#x: %s", resp.Status, resp.Payload)
	return string(resp.Payload), code
}

func callTemplateMCP(t *testing.T, templates device.DeviceTemplateService, profiles device.DeviceProfileService, tt templateTenantCase, call templateCall) (string, codes.Code) {
	t.Helper()
	registry := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceTemplateService: templates, DeviceProfileService: profiles,
		PlatformTenantID: testOperatingTenant, PEPClient: templateTestPEPClient{permissionDecider: tt.decider()},
	}), logging.DefaultLogger())
	ctx := mcp.ContextWithAuthorizedContext(mcp.ContextWithToken(context.Background(), "tok"), tt.grant())
	id := strconv.FormatUint(templateTestID, 10)
	var tool string
	args := map[string]interface{}{"id": id}
	switch call.op {
	case templateOpGet:
		tool = "device_template_get"
	case templateOpList:
		tool, args = "device_template_list", map[string]interface{}{}
	case templateOpUpdate:
		tool = "device_template_update"
		args["name"], args["tenant_id"] = "renamed", call.tenantID
	case templateOpDelete:
		tool = "device_template_delete"
	case templateOpToProfile:
		tool = "profile_create_from_template"
		args = map[string]interface{}{"template_id": id, "overrides": map[string]interface{}{"name": "node-01"}}
	}
	result, err := registry.ExecuteTool(ctx, tool, args)
	if err != nil {
		return err.Error(), status.Code(err)
	}
	reply, err := json.Marshal(result)
	require.NoError(t, err)
	return string(reply), codes.OK
}

// TestDeviceTemplate_CallerTenant verifies every transport serves a stored
// template to its own tenant and to a permitted system tenant only, moves it
// only for a caller of both tenants, and sends no BMC password.
func TestDeviceTemplate_CallerTenant(t *testing.T) {
	callers := map[string]struct {
		templateTenantCase
		// want answers a call on the template, wantMove an update that names
		// templateTestOtherTenant.
		want, wantMove codes.Code
	}{
		"own tenant":     {templateTenantCase{callerTenant: templateTestTenant}, codes.OK, codes.PermissionDenied},
		"another tenant": {templateTenantCase{callerTenant: templateTestOtherTenant}, codes.NotFound, codes.NotFound},
		"system tenant":  {templateTenantCase{callerTenant: testOperatingTenant}, codes.OK, codes.OK},
		"system tenant, no permission": {
			templateTenantCase{callerTenant: testOperatingTenant, pep: templateTestPEP{}}, codes.NotFound, codes.NotFound},
		"system tenant, no permission in the new tenant": {
			templateTenantCase{callerTenant: testOperatingTenant, pep: templateTestPEP{allow: []string{templateTestTenant}}},
			codes.OK, codes.PermissionDenied},
	}
	calls := map[string]templateCall{
		"get":    {op: templateOpGet},
		"list":   {op: templateOpList},
		"update": {op: templateOpUpdate},
		"move":   {op: templateOpUpdate, tenantID: templateTestOtherTenant},
		"delete": {op: templateOpDelete},
	}
	for transport, run := range templateTransports {
		for callerName, caller := range callers {
			for callName, call := range calls {
				t.Run(transport+"/"+callerName+"/"+callName, func(t *testing.T) {
					svcs := storeTenantTemplate(t, templateTestTenant)
					want := caller.want
					if call.tenantID != "" {
						want = caller.wantMove
					}
					reply, code := run(t, svcs.templates, svcs.profiles, caller.templateTenantCase, call)
					assert.NotContains(t, reply, "bmc-test-value")
					if call.op == templateOpList {
						// Another tenant's template is left out of the list.
						require.Equal(t, codes.OK, code, reply)
						if want == codes.OK {
							assert.Contains(t, reply, "bare-metal")
						} else {
							assert.NotContains(t, reply, "bare-metal")
						}
						return
					}
					require.Equal(t, want, code, reply)

					stored, err := svcs.templates.Get(context.Background(), templateTestID)
					if want == codes.OK && call.op == templateOpDelete {
						require.Error(t, err)
						return
					}
					require.NoError(t, err)
					wantName, wantTenant := "bare-metal", templateTestTenant
					if want == codes.OK && call.op == templateOpUpdate {
						wantName = "renamed"
						if call.tenantID != "" {
							wantTenant = call.tenantID
						}
					}
					assert.Equal(t, wantName, stored.Name)
					assert.Equal(t, wantTenant, stored.TenantID)
				})
			}
		}
	}
}

// TestDeviceTemplate_StoreErrorText verifies no transport sends the text of a
// template store's error.
func TestDeviceTemplate_StoreErrorText(t *testing.T) {
	svcs := newRealTemplateServices(t)
	for transport, run := range templateTransports {
		for _, op := range []string{templateOpGet, templateOpList, templateOpUpdate, templateOpDelete, templateOpToProfile} {
			t.Run(transport+"/"+op, func(t *testing.T) {
				reply, code := run(t, brokenTemplateStore{}, svcs.profiles,
					templateTenantCase{callerTenant: templateTestTenant}, templateCall{op: op})
				assert.Equal(t, codes.Internal, code, reply)
				assert.NotContains(t, reply, "route not found")
			})
		}
	}
}

// TestCreateProfileFromTemplate_BMCOverride verifies gRPC and QUIC refuse BMC
// settings in the overrides by name and store nothing.
func TestCreateProfileFromTemplate_BMCOverride(t *testing.T) {
	req := &platformv1.CreateProfileFromTemplateRequest{
		TemplateId: templateTestID,
		Overrides:  &platformv1.DeviceProfile{Name: "node-01", Bmc: &platformv1.BMCConfig{Address: "other.example.com"}},
	}
	assertNoProfile := func(t *testing.T, svcs realTemplateServices) {
		count, err := svcs.profiles.Count(context.Background())
		require.NoError(t, err)
		assert.Zero(t, count, "a refused create stores nothing")
	}
	t.Run("gRPC", func(t *testing.T) {
		svcs := storeTenantTemplate(t, templateTestTenant)
		svc := NewDeviceGRPCService(nil, svcs.profiles, logging.DefaultLogger().Slog(), WithDeviceTemplateService(svcs.templates))
		_, err := svc.CreateProfileFromTemplate(localOperatorContext(), req)
		require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		require.ErrorContains(t, err, "overrides.bmc")
		assertNoProfile(t, svcs)
	})
	t.Run("QUIC", func(t *testing.T) {
		svcs := storeTenantTemplate(t, templateTestTenant)
		handler := newTestQUICServiceHandler(logging.DefaultLogger(), WithQUICDeviceService(newMockDeviceService()),
			WithQUICDeviceProfileService(svcs.profiles), WithQUICDeviceTemplateService(svcs.templates))
		resp, handled := handler.handleDeviceProfileCategorySub(localOperatorContext(),
			encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, quicwire.DeviceSubProfileFromTemplate, req))
		require.True(t, handled)
		require.Equal(t, quicwire.StatusInvalidArgument, resp.Status, "%s", resp.Payload)
		assert.Contains(t, string(resp.Payload), "overrides.bmc")
		assertNoProfile(t, svcs)
	})
}

// deadlinePEP records the deadline of a check and allows it.
type deadlinePEP struct{ deadline *time.Time }

func (p deadlinePEP) Check(ctx context.Context, _ *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
	*p.deadline, _ = ctx.Deadline()
	return &sdkiam.CheckResponse{Allowed: true}, nil
}

// TestTemplateAuthorizer_CheckHasADeadline verifies a decision point that does
// not answer cannot hold a request that has no deadline of its own.
func TestTemplateAuthorizer_CheckHasADeadline(t *testing.T) {
	ctx := webiam.SetAuthorizedContext(context.Background(), templateTenantCase{callerTenant: testOperatingTenant}.grant())
	var deadline time.Time
	require.NoError(t, templateAuthorizer(deadlinePEP{&deadline}, testOperatingTenant)(ctx, templateTestTenant))
	require.False(t, deadline.IsZero(), "the check had no deadline")
	assert.WithinDuration(t, time.Now().Add(iamRequestTimeout), deadline, 5*time.Second)
}
