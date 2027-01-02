// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/local"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// The tenants of the template tenant tests.
const (
	templateSystemTenant = "system"
	templateTenantA      = "tenant-a"
	templateTenantB      = "tenant-b"
)

// absentTemplateID is the ID of no stored template.
const absentTemplateID = uint64(987654321012345)

// The template verbs a transport serves.
const (
	templateCreate  = "create"
	templateGet     = "get"
	templateList    = "list"
	templateUpdate  = "update"
	templateDelete  = "delete"
	templateFind    = "find-by-name"
	templateProfile = "create-profile"
)

// templateCall is what a template request names. An empty field is left out
// of the request.
type templateCall struct {
	id     uint64
	tenant string
	name   string
	// profile is the ID a create-profile request picks for the profile.
	profile uint64
}

// templateAnswer is a transport's answer to a template request. class is OK
// or the refusal's gRPC class, and text is the refusal's own words.
type templateAnswer struct {
	class  codes.Code
	text   string
	id     uint64
	tenant string
	ids    []uint64
	total  int
}

// templateTransport is one transport of the template verbs.
type templateTransport struct {
	name string
	// operator marks the Unix socket, whose caller is the local operator
	// whatever tenant a call is made for.
	operator bool
	// overridesNoTenant marks a transport whose profile overrides carry no
	// tenant, so a create-profile request cannot name one.
	overridesNoTenant bool
	verbs             []string
	call              func(t *testing.T, caller, verb string, req templateCall) templateAnswer
}

// caller is the tenant the transport's ordinary caller acts in.
func (s templateTransport) caller() string {
	if s.operator {
		return templateSystemTenant
	}
	return templateTenantA
}

func (s templateTransport) serves(verb string) bool {
	for _, served := range s.verbs {
		if served == verb {
			return true
		}
	}
	return false
}

// commonTemplateVerbs are the verbs every transport serves.
var commonTemplateVerbs = []string{
	templateCreate, templateGet, templateList, templateUpdate, templateDelete, templateProfile,
}

// newTemplateTransports serves one template store on every transport, held
// to the caller's tenant with systemTenantID as the system tenant.
func newTemplateTransports(t *testing.T, systemTenantID string) ([]templateTransport, realTemplateServices) {
	t.Helper()
	svcs := newRealTemplateServices(t)
	return templateTransportsOver(t, systemTenantID, svcs), svcs
}

// templateTransportsOver serves the store of svcs on every transport.
func templateTransportsOver(t *testing.T, systemTenantID string, svcs realTemplateServices) []templateTransport {
	t.Helper()
	held := tenantDeviceTemplates(svcs.templates, systemTenantID)

	grpcService := NewDeviceGRPCService(newMockDeviceService(), svcs.profiles, nil, WithDeviceTemplateService(held))
	serverTLS := local.NewCredentials()
	lis, socket := testUnixListener(t)
	unixClient := serveDeviceGRPC(t, grpcService, lis, "unix://"+socket, serverTLS, local.NewCredentials(), nil,
		callerInterceptor(func(ctx context.Context) context.Context {
			return peercred.ContextWithUnixCredentials(ctx, peercred.UnixCredentials{UID: 0})
		}))

	quicHandler := newTestQUICServiceHandler(logging.DefaultLogger(),
		WithQUICDeviceService(newMockDeviceService()),
		WithQUICDeviceProfileService(svcs.profiles),
		WithQUICDeviceTemplateService(held))

	registry := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{
		DeviceProfileService:  svcs.profiles,
		DeviceTemplateService: held,
	}), logging.DefaultLogger())

	tokens := iamRESTTokens{}
	for _, tenantID := range []string{templateSystemTenant, templateTenantA, templateTenantB} {
		tokens[tenantID] = platformtoken.AuthorizedContext{
			Subject: "caller of " + tenantID, TenantID: tenantID, Scopes: []string{mtlsOperatorScope},
		}
	}
	rest := &RESTServer{router: mux.NewRouter(), logger: slog.Default()}
	require.NoError(t, rest.SetDeviceRouterHandlers(logging.DefaultLogger(), routeTableDeviceService{}, svcs.profiles,
		held, grpcService, restapi.NewScopeGuard(tokens, nil, nil), systemTenantID))

	return []templateTransport{
		{name: "gRPC", verbs: commonTemplateVerbs, call: func(_ *testing.T, caller, verb string, req templateCall) templateAnswer {
			return callTemplateGRPC(tokenCallerContext(caller), localDeviceClient{grpcService}, verb, req)
		}},
		{name: "Unix", operator: true, verbs: commonTemplateVerbs, call: func(_ *testing.T, _, verb string, req templateCall) templateAnswer {
			return callTemplateGRPC(context.Background(), remoteDeviceClient{unixClient}, verb, req)
		}},
		{name: "QUIC", verbs: commonTemplateVerbs, call: func(t *testing.T, caller, verb string, req templateCall) templateAnswer {
			return callTemplateQUIC(t, tokenCallerContext(caller), quicHandler, verb, req)
		}},
		{name: "MCP", overridesNoTenant: true, verbs: commonTemplateVerbs, call: func(t *testing.T, caller, verb string, req templateCall) templateAnswer {
			return callTemplateMCP(t, tokenCallerContext(caller), registry, verb, req)
		}},
		{name: "REST", overridesNoTenant: true, verbs: append([]string{templateFind}, commonTemplateVerbs...), call: func(t *testing.T, caller, verb string, req templateCall) templateAnswer {
			return callTemplateREST(t, rest, caller, verb, req)
		}},
	}
}

// templateRPCs are the template RPCs of DeviceService, called in process or
// through a client.
type templateRPCs interface {
	CreateTemplate(context.Context, *platformv1.DeviceTemplateCreateRequest) (*platformv1.DeviceTemplateCreateResponse, error)
	GetTemplate(context.Context, *platformv1.DeviceTemplateGetRequest) (*platformv1.DeviceTemplateGetResponse, error)
	ListTemplates(context.Context, *platformv1.DeviceTemplateListRequest) (*platformv1.DeviceTemplateListResponse, error)
	UpdateTemplate(context.Context, *platformv1.DeviceTemplateUpdateRequest) (*platformv1.DeviceTemplateUpdateResponse, error)
	DeleteTemplate(context.Context, *platformv1.DeviceTemplateDeleteRequest) (*platformv1.DeviceTemplateDeleteResponse, error)
	CreateProfileFromTemplate(context.Context, *platformv1.CreateProfileFromTemplateRequest) (*platformv1.CreateProfileResponse, error)
}

type localDeviceClient struct{ *DeviceGRPCService }

type remoteDeviceClient struct {
	client platformv1.DeviceServiceClient
}

func (c remoteDeviceClient) CreateTemplate(ctx context.Context, req *platformv1.DeviceTemplateCreateRequest) (*platformv1.DeviceTemplateCreateResponse, error) {
	return c.client.CreateTemplate(ctx, req)
}

func (c remoteDeviceClient) GetTemplate(ctx context.Context, req *platformv1.DeviceTemplateGetRequest) (*platformv1.DeviceTemplateGetResponse, error) {
	return c.client.GetTemplate(ctx, req)
}

func (c remoteDeviceClient) ListTemplates(ctx context.Context, req *platformv1.DeviceTemplateListRequest) (*platformv1.DeviceTemplateListResponse, error) {
	return c.client.ListTemplates(ctx, req)
}

func (c remoteDeviceClient) UpdateTemplate(ctx context.Context, req *platformv1.DeviceTemplateUpdateRequest) (*platformv1.DeviceTemplateUpdateResponse, error) {
	return c.client.UpdateTemplate(ctx, req)
}

func (c remoteDeviceClient) DeleteTemplate(ctx context.Context, req *platformv1.DeviceTemplateDeleteRequest) (*platformv1.DeviceTemplateDeleteResponse, error) {
	return c.client.DeleteTemplate(ctx, req)
}

func (c remoteDeviceClient) CreateProfileFromTemplate(ctx context.Context, req *platformv1.CreateProfileFromTemplateRequest) (*platformv1.CreateProfileResponse, error) {
	return c.client.CreateProfileFromTemplate(ctx, req)
}

// templateMessage is the template a create or update request carries.
func templateMessage(req templateCall) *platformv1.DeviceTemplate {
	return &platformv1.DeviceTemplate{
		Id:       req.id,
		TenantId: req.tenant,
		Name:     req.name,
		Role:     platformv1.DeviceRole_DEVICE_ROLE_EDGE,
		Config:   []byte(testTemplateConfigYAML),
	}
}

// profileOverrides are the overrides a create-profile request carries.
func profileOverrides(req templateCall) *platformv1.DeviceProfile {
	return &platformv1.DeviceProfile{Id: req.profile, TenantId: req.tenant, Name: "from-template"}
}

func templateListAnswer(templates []*platformv1.DeviceTemplate, total uint64) templateAnswer {
	answer := templateAnswer{total: int(total)}
	for _, template := range templates {
		answer.ids = append(answer.ids, template.GetId())
	}
	return answer
}

func callTemplateGRPC(ctx context.Context, rpcs templateRPCs, verb string, req templateCall) templateAnswer {
	var answer templateAnswer
	var err error
	switch verb {
	case templateCreate:
		var resp *platformv1.DeviceTemplateCreateResponse
		resp, err = rpcs.CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{Template: templateMessage(req)})
		answer.id, answer.tenant = resp.GetTemplate().GetId(), resp.GetTemplate().GetTenantId()
	case templateGet:
		var resp *platformv1.DeviceTemplateGetResponse
		resp, err = rpcs.GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: req.id})
		answer.id, answer.tenant = resp.GetTemplate().GetId(), resp.GetTemplate().GetTenantId()
	case templateList:
		var resp *platformv1.DeviceTemplateListResponse
		resp, err = rpcs.ListTemplates(ctx, &platformv1.DeviceTemplateListRequest{})
		answer = templateListAnswer(resp.GetTemplates(), resp.GetPagination().GetTotalItems())
	case templateUpdate:
		var resp *platformv1.DeviceTemplateUpdateResponse
		resp, err = rpcs.UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{Template: templateMessage(req)})
		answer.id, answer.tenant = resp.GetTemplate().GetId(), resp.GetTemplate().GetTenantId()
	case templateDelete:
		_, err = rpcs.DeleteTemplate(ctx, &platformv1.DeviceTemplateDeleteRequest{Id: req.id})
	case templateProfile:
		var resp *platformv1.CreateProfileResponse
		resp, err = rpcs.CreateProfileFromTemplate(ctx, &platformv1.CreateProfileFromTemplateRequest{
			TemplateId: req.id, Overrides: profileOverrides(req),
		})
		answer.id, answer.tenant = resp.GetProfile().GetId(), resp.GetProfile().GetTenantId()
	}
	if err != nil {
		return templateAnswer{class: status.Code(err), text: status.Convert(err).Message()}
	}
	return answer
}

// quicTemplateClass maps the QUIC statuses of a refused template request to
// their gRPC class.
var quicTemplateClass = map[byte]codes.Code{
	quicwire.StatusNotFound:         codes.NotFound,
	quicwire.StatusPermissionDenied: codes.PermissionDenied,
	quicwire.StatusAlreadyExists:    codes.AlreadyExists,
	quicwire.StatusInternalError:    codes.Internal,
}

func callTemplateQUIC(t *testing.T, ctx context.Context, handler *QUICServiceHandler, verb string, req templateCall) templateAnswer {
	t.Helper()
	send := func(subOp byte, msg, out any) (templateAnswer, bool) {
		resp := handler.HandleRequest(ctx, encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, subOp, msg))
		if resp.Status != quicwire.StatusOK {
			class, known := quicTemplateClass[resp.Status]
			require.True(t, known, "%s answered status %#x: %s", verb, resp.Status, resp.Payload)
			return templateAnswer{class: class, text: string(resp.Payload)}, false
		}
		decodeQUICResponse(t, resp, out)
		return templateAnswer{}, true
	}
	switch verb {
	case templateCreate:
		var resp platformv1.DeviceTemplateCreateResponse
		if refused, ok := send(quicwire.DeviceSubTemplateCreate, &platformv1.DeviceTemplateCreateRequest{Template: templateMessage(req)}, &resp); !ok {
			return refused
		}
		return templateAnswer{id: resp.GetTemplate().GetId(), tenant: resp.GetTemplate().GetTenantId()}
	case templateGet:
		var resp platformv1.DeviceTemplateGetResponse
		if refused, ok := send(quicwire.DeviceSubTemplateGet, &platformv1.DeviceTemplateGetRequest{Id: req.id}, &resp); !ok {
			return refused
		}
		return templateAnswer{id: resp.GetTemplate().GetId(), tenant: resp.GetTemplate().GetTenantId()}
	case templateList:
		var resp platformv1.DeviceTemplateListResponse
		if refused, ok := send(quicwire.DeviceSubTemplateList, &platformv1.DeviceTemplateListRequest{}, &resp); !ok {
			return refused
		}
		return templateListAnswer(resp.GetTemplates(), resp.GetPagination().GetTotalItems())
	case templateUpdate:
		var resp platformv1.DeviceTemplateUpdateResponse
		if refused, ok := send(quicwire.DeviceSubTemplateUpdate, &platformv1.DeviceTemplateUpdateRequest{Template: templateMessage(req)}, &resp); !ok {
			return refused
		}
		return templateAnswer{id: resp.GetTemplate().GetId(), tenant: resp.GetTemplate().GetTenantId()}
	case templateDelete:
		var resp platformv1.DeviceTemplateDeleteResponse
		refused, _ := send(quicwire.DeviceSubTemplateDelete, &platformv1.DeviceTemplateDeleteRequest{Id: req.id}, &resp)
		return refused
	default:
		var resp platformv1.CreateProfileResponse
		if refused, ok := send(quicwire.DeviceSubProfileFromTemplate, &platformv1.CreateProfileFromTemplateRequest{
			TemplateId: req.id, Overrides: profileOverrides(req),
		}, &resp); !ok {
			return refused
		}
		return templateAnswer{id: resp.GetProfile().GetId(), tenant: resp.GetProfile().GetTenantId()}
	}
}

func callTemplateMCP(t *testing.T, ctx context.Context, registry *mcp.ToolRegistry, verb string, req templateCall) templateAnswer {
	t.Helper()
	id := strconv.FormatUint(req.id, 10)
	fields := map[string]interface{}{"name": req.name, "role": "edge", "config": testTemplateConfigYAML}
	if req.tenant != "" {
		fields["tenant_id"] = req.tenant
	}
	tool, args := "", map[string]interface{}{}
	switch verb {
	case templateCreate:
		tool, args = "device_template_create", fields
	case templateGet:
		tool, args["id"] = "device_template_get", id
	case templateList:
		tool = "device_template_list"
	case templateUpdate:
		fields["id"] = id
		tool, args = "device_template_update", fields
	case templateDelete:
		tool, args["id"] = "device_template_delete", id
	default:
		overrides := map[string]interface{}{"name": "from-template"}
		if req.tenant != "" {
			overrides["tenant_id"] = req.tenant
		}
		tool, args["template_id"], args["overrides"] = "profile_create_from_template", id, overrides
	}

	result, err := registry.ExecuteTool(ctx, tool, args)
	if err != nil {
		return templateAnswer{class: status.Code(err), text: err.Error()}
	}
	object, ok := result.(map[string]interface{})
	require.True(t, ok, "%s returned %T", tool, result)
	if verb == templateList {
		answer := templateAnswer{total: object["total"].(int)}
		for _, template := range object["templates"].([]interface{}) {
			answer.ids = append(answer.ids, toolResultID(t, template))
		}
		return answer
	}
	tenantID, _ := object["tenant_id"].(string)
	return templateAnswer{id: toolResultID(t, object), tenant: tenantID}
}

// restTemplateClass maps the HTTP statuses of a refused template request to
// their gRPC class.
var restTemplateClass = map[int]codes.Code{
	http.StatusNotFound:            codes.NotFound,
	http.StatusForbidden:           codes.PermissionDenied,
	http.StatusConflict:            codes.AlreadyExists,
	http.StatusInternalServerError: codes.Internal,
}

func callTemplateREST(t *testing.T, server *RESTServer, token, verb string, req templateCall) templateAnswer {
	t.Helper()
	const base = "/api/v1/device/templates"
	path := base + "/" + strconv.FormatUint(req.id, 10)
	fields := map[string]any{"name": req.name, "role": "edge", "config": []byte(testTemplateConfigYAML)}
	if req.tenant != "" {
		fields["tenant_id"] = req.tenant
	}
	method, body := http.MethodGet, map[string]any{}
	switch verb {
	case templateCreate:
		if req.id != 0 {
			fields["id"] = strconv.FormatUint(req.id, 10)
		}
		method, path, body = http.MethodPost, base, fields
	case templateList:
		path = base
	case templateUpdate:
		method, body = http.MethodPut, fields
	case templateDelete:
		method = http.MethodDelete
	case templateFind:
		path = base + "/name/" + req.name
		if req.tenant != "" {
			path += "?tenant_id=" + req.tenant
		}
	case templateProfile:
		overrides := map[string]any{"name": "from-template"}
		if req.profile != 0 {
			overrides["id"] = strconv.FormatUint(req.profile, 10)
		}
		if req.tenant != "" {
			overrides["tenant_id"] = req.tenant
		}
		method, path, body = http.MethodPost, path+"/create-profile", map[string]any{"overrides": overrides}
	}

	raw, err := json.Marshal(body)
	require.NoError(t, err)
	request := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	server.router.ServeHTTP(recorder, request)
	if recorder.Code == http.StatusNoContent {
		return templateAnswer{}
	}

	var envelope struct {
		Error   string `json:"error"`
		Payload struct {
			ID         wsdevice.ID                 `json:"id"`
			TenantID   string                      `json:"tenant_id"`
			Templates  []wsdevice.TemplateResponse `json:"templates"`
			Pagination wsdevice.PaginationResponse `json:"pagination"`
		} `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &envelope), recorder.Body.String())
	if recorder.Code >= http.StatusBadRequest {
		class, known := restTemplateClass[recorder.Code]
		require.True(t, known, "%s answered %d: %s", verb, recorder.Code, recorder.Body.String())
		return templateAnswer{class: class, text: envelope.Error}
	}
	answer := templateAnswer{
		id:     uint64(envelope.Payload.ID),
		tenant: envelope.Payload.TenantID,
		total:  envelope.Payload.Pagination.Total,
	}
	for _, template := range envelope.Payload.Templates {
		answer.ids = append(answer.ids, uint64(template.ID))
	}
	return answer
}

// storeTenantTemplate stores a template of tenantID straight in the store.
func storeTenantTemplate(t *testing.T, svcs realTemplateServices, tenantID, name string) *entities.DeviceTemplate {
	t.Helper()
	template := &entities.DeviceTemplate{
		ID:       device.NewID(),
		TenantID: tenantID,
		Name:     name,
		Role:     entities.DeviceRoleEdge,
		Config:   []byte(testTemplateConfigYAML),
	}
	require.NoError(t, svcs.templates.Save(context.Background(), template))
	return template
}

// requireAnsweredAsUnknown makes verb's request for template and for one that
// is not stored, and requires the same class and the same words for both.
func requireAnsweredAsUnknown(t *testing.T, transport templateTransport, caller, verb string, template *entities.DeviceTemplate) {
	t.Helper()
	const absentName = "absent-template"
	normal := func(answer templateAnswer, id uint64, name string) string {
		return strings.NewReplacer(strconv.FormatUint(id, 10), "<id>", name, "<name>").Replace(answer.text)
	}
	foreign := transport.call(t, caller, verb, templateCall{id: template.ID, name: template.Name})
	unknown := transport.call(t, caller, verb, templateCall{id: absentTemplateID, name: absentName})
	assert.Equal(t, codes.NotFound, unknown.class, "an unknown template: %s", unknown.text)
	assert.Equal(t, unknown.class, foreign.class, "another tenant's template: %s", foreign.text)
	assert.Equal(t, normal(unknown, absentTemplateID, absentName), normal(foreign, template.ID, template.Name))
}

// requireTemplateUntouched requires the store to hold template as it was.
func requireTemplateUntouched(t *testing.T, svcs realTemplateServices, template *entities.DeviceTemplate) {
	t.Helper()
	stored, err := svcs.templates.Get(context.Background(), template.ID)
	require.NoError(t, err, "the template is gone")
	assert.Equal(t, template.Name, stored.Name)
	assert.Equal(t, template.TenantID, stored.TenantID)
}

func requireNoProfiles(t *testing.T, svcs realTemplateServices) {
	t.Helper()
	count, err := svcs.profiles.Count(context.Background())
	require.NoError(t, err)
	assert.Zero(t, count, "a refused request stored a profile")
}

// eachTemplateTransport runs check on every transport, each with its own
// store.
func eachTemplateTransport(t *testing.T, systemTenantID string, check func(*testing.T, templateTransport, realTemplateServices)) {
	t.Helper()
	names, _ := newTemplateTransports(t, systemTenantID)
	for i := range names {
		t.Run(names[i].name, func(t *testing.T) {
			transports, svcs := newTemplateTransports(t, systemTenantID)
			check(t, transports[i], svcs)
		})
	}
}

// addressedTemplateVerbs name one stored template.
var addressedTemplateVerbs = []string{templateGet, templateUpdate, templateFind, templateProfile, templateDelete}

func TestDeviceTemplates_EveryVerbIsHeldToTheTenant(t *testing.T) {
	eachTemplateTransport(t, templateSystemTenant, func(t *testing.T, transport templateTransport, svcs realTemplateServices) {
		caller := transport.caller()
		foreign := storeTenantTemplate(t, svcs, templateTenantB, "template-of-b")

		for _, verb := range addressedTemplateVerbs {
			if !transport.serves(verb) {
				continue
			}
			t.Run(verb+" another tenant's template", func(t *testing.T) {
				requireAnsweredAsUnknown(t, transport, caller, verb, foreign)
				requireTemplateUntouched(t, svcs, foreign)
				requireNoProfiles(t, svcs)
			})
		}

		created := transport.call(t, caller, templateCreate, templateCall{name: "own"})
		require.Equal(t, codes.OK, created.class, created.text)
		assert.Equal(t, caller, created.tenant, "a template records its creator's tenant")
		stored, err := svcs.templates.Get(context.Background(), created.id)
		require.NoError(t, err)
		assert.Equal(t, caller, stored.TenantID)

		for _, verb := range []string{templateCreate, templateUpdate, templateFind, templateProfile} {
			if !transport.serves(verb) || verb == templateProfile && transport.overridesNoTenant {
				continue
			}
			t.Run(verb+" naming another tenant", func(t *testing.T) {
				req := templateCall{tenant: templateTenantB, name: "own"}
				if verb != templateCreate {
					req.id = created.id
				}
				refused := transport.call(t, caller, verb, req)
				assert.Equal(t, codes.PermissionDenied, refused.class, refused.text)
				requireNoProfiles(t, svcs)
				count, err := svcs.templates.Count(context.Background())
				require.NoError(t, err)
				assert.Equal(t, 2, count)
			})
		}

		// device_template_create takes no id.
		if transport.name != "MCP" {
			t.Run("create under another tenant's id", func(t *testing.T) {
				// The answer is the one a free id gets, and each tenant keeps
				// its own template under the id.
				picked := templateCall{id: foreign.ID, name: "same-id"}
				free := transport.call(t, caller, templateCreate, templateCall{id: absentTemplateID, name: "free-id"})
				require.Equal(t, codes.OK, free.class, free.text)
				made := transport.call(t, caller, templateCreate, picked)
				require.Equal(t, codes.OK, made.class, made.text)
				assert.Equal(t, foreign.ID, made.id)
				assert.Equal(t, caller, made.tenant)
				requireTemplateUntouched(t, svcs, foreign)

				got := transport.call(t, caller, templateGet, picked)
				assert.Equal(t, foreign.ID, got.id, got.text)
				assert.Equal(t, caller, got.tenant)
				listed := transport.call(t, caller, templateList, templateCall{})
				assert.ElementsMatch(t, []uint64{created.id, absentTemplateID, foreign.ID}, listed.ids)

				deleted := transport.call(t, caller, templateDelete, picked)
				require.Equal(t, codes.OK, deleted.class, deleted.text)
				gone := transport.call(t, caller, templateGet, picked)
				assert.Equal(t, codes.NotFound, gone.class, gone.text)
				requireTemplateUntouched(t, svcs, foreign)
			})
		}

		t.Run("own template", func(t *testing.T) {
			got := transport.call(t, caller, templateGet, templateCall{id: created.id})
			assert.Equal(t, created.id, got.id, got.text)
			if transport.serves(templateFind) {
				for _, named := range []string{"", caller} {
					found := transport.call(t, caller, templateFind, templateCall{tenant: named, name: "own"})
					assert.Equal(t, created.id, found.id, found.text)
				}
			}
			updated := transport.call(t, caller, templateUpdate, templateCall{id: created.id, tenant: caller, name: "own-v2"})
			require.Equal(t, codes.OK, updated.class, updated.text)
			reread, err := svcs.templates.Get(context.Background(), created.id)
			require.NoError(t, err)
			assert.Equal(t, "own-v2", reread.Name)
			assert.Equal(t, caller, reread.TenantID, "an update keeps the template in its tenant")

			deleted := transport.call(t, caller, templateDelete, templateCall{id: created.id})
			require.Equal(t, codes.OK, deleted.class, deleted.text)
			_, err = svcs.templates.Get(context.Background(), created.id)
			require.Error(t, err, "the deleted template is still stored")
		})
	})
}

// The system tenant's administrator has no right in another tenant.
func TestDeviceTemplates_SystemAdministratorNotFound(t *testing.T) {
	eachTemplateTransport(t, templateSystemTenant, func(t *testing.T, transport templateTransport, svcs realTemplateServices) {
		foreign := storeTenantTemplate(t, svcs, templateTenantA, "template-of-a")
		for _, verb := range addressedTemplateVerbs {
			if !transport.serves(verb) {
				continue
			}
			t.Run(verb, func(t *testing.T) {
				requireAnsweredAsUnknown(t, transport, templateSystemTenant, verb, foreign)
				requireTemplateUntouched(t, svcs, foreign)
				requireNoProfiles(t, svcs)
			})
		}
		listed := transport.call(t, templateSystemTenant, templateList, templateCall{})
		require.Equal(t, codes.OK, listed.class, listed.text)
		assert.Empty(t, listed.ids)
		assert.Zero(t, listed.total)
	})
}

func TestDeviceTemplates_OperatorActsInTheSystemTenant(t *testing.T) {
	unix := func(t *testing.T, systemTenantID string) (templateTransport, realTemplateServices) {
		t.Helper()
		transports, svcs := newTemplateTransports(t, systemTenantID)
		for _, transport := range transports {
			if transport.operator {
				return transport, svcs
			}
		}
		require.FailNow(t, "no Unix transport")
		return templateTransport{}, svcs
	}

	t.Run("system tenant's templates", func(t *testing.T) {
		operator, svcs := unix(t, templateSystemTenant)
		system := storeTenantTemplate(t, svcs, templateSystemTenant, "template-of-system")
		created := operator.call(t, "", templateCreate, templateCall{name: "by-operator"})
		require.Equal(t, codes.OK, created.class, created.text)
		assert.Equal(t, templateSystemTenant, created.tenant)

		listed := operator.call(t, "", templateList, templateCall{})
		assert.ElementsMatch(t, []uint64{system.ID, created.id}, listed.ids)

		profile := operator.call(t, "", templateProfile, templateCall{id: system.ID})
		require.Equal(t, codes.OK, profile.class, profile.text)
		assert.Equal(t, templateSystemTenant, profile.tenant)
	})

	t.Run("no system tenant", func(t *testing.T) {
		operator, svcs := unix(t, "")
		stored := storeTenantTemplate(t, svcs, templateTenantA, "template-of-a")
		unowned := storeTenantTemplate(t, svcs, "", "unowned")
		for _, verb := range operator.verbs {
			for _, template := range []*entities.DeviceTemplate{stored, unowned} {
				refused := operator.call(t, "", verb, templateCall{id: template.ID, name: template.Name})
				assert.Equal(t, codes.PermissionDenied, refused.class, "%s: %s", verb, refused.text)
				requireTemplateUntouched(t, svcs, template)
			}
		}
		requireNoProfiles(t, svcs)
	})

	t.Run("another local user", func(t *testing.T) {
		svcs := newRealTemplateServices(t)
		held := tenantDeviceTemplates(svcs.templates, templateSystemTenant)
		stranger := peercred.ContextWithUnixCredentials(context.Background(), peercred.UnixCredentials{UID: 4_000_000_000})
		for name, ctx := range map[string]context.Context{"unprivileged": stranger, "no credential": context.Background()} {
			_, err := held.Count(ctx)
			var refused wsdevice.ErrTemplateCallerRefused
			require.ErrorAs(t, err, &refused, name)
			assert.Equal(t, codes.PermissionDenied, status.Code(deviceTemplateStatusError(err)), name)
		}
	})
}

// A template stored without a tenant is the system tenant's, and nobody
// else's.
func TestDeviceTemplates_WithoutTenantBelongsToTheSystemTenant(t *testing.T) {
	eachTemplateTransport(t, templateSystemTenant, func(t *testing.T, transport templateTransport, svcs realTemplateServices) {
		unowned := storeTenantTemplate(t, svcs, "", "unowned")

		if !transport.operator {
			for _, verb := range addressedTemplateVerbs {
				if transport.serves(verb) {
					requireAnsweredAsUnknown(t, transport, templateTenantA, verb, unowned)
				}
			}
			requireTemplateUntouched(t, svcs, unowned)
			requireNoProfiles(t, svcs)
			assert.Empty(t, transport.call(t, templateTenantA, templateList, templateCall{}).ids)
		}

		listed := transport.call(t, templateSystemTenant, templateList, templateCall{})
		assert.Equal(t, []uint64{unowned.ID}, listed.ids)
		got := transport.call(t, templateSystemTenant, templateGet, templateCall{id: unowned.ID})
		assert.Equal(t, unowned.ID, got.id, got.text)
		assert.Equal(t, templateSystemTenant, got.tenant)
		if transport.serves(templateFind) {
			found := transport.call(t, templateSystemTenant, templateFind, templateCall{name: "unowned"})
			assert.Equal(t, unowned.ID, found.id, found.text)
		}

		updated := transport.call(t, templateSystemTenant, templateUpdate, templateCall{id: unowned.ID, name: "owned"})
		require.Equal(t, codes.OK, updated.class, updated.text)
		stored, err := svcs.templates.Get(context.Background(), unowned.ID)
		require.NoError(t, err)
		assert.Equal(t, templateSystemTenant, stored.TenantID, "an update records the owner")
	})
}

func TestListTemplates_OwnTenantOnly(t *testing.T) {
	eachTemplateTransport(t, templateSystemTenant, func(t *testing.T, transport templateTransport, svcs realTemplateServices) {
		caller := transport.caller()
		var own []uint64
		for i := range 3 {
			own = append(own, storeTenantTemplate(t, svcs, caller, "own-"+strconv.Itoa(i)).ID)
			storeTenantTemplate(t, svcs, templateTenantB, "other-"+strconv.Itoa(i))
		}
		listed := transport.call(t, caller, templateList, templateCall{})
		require.Equal(t, codes.OK, listed.class, listed.text)
		assert.ElementsMatch(t, own, listed.ids)
		assert.Equal(t, len(own), listed.total, "the total counts the caller's templates only")
	})

	t.Run("pages", func(t *testing.T) {
		svc, svcs := newTemplateDeviceGRPC(t)
		var own []uint64
		for i := range 5 {
			own = append(own, storeTenantTemplate(t, svcs, testTemplateTenant, "own-"+strconv.Itoa(i)).ID)
			storeTenantTemplate(t, svcs, templateTenantB, "other-"+strconv.Itoa(i))
		}
		var seen []uint64
		for page, want := range map[uint32]int{1: 2, 2: 2, 3: 1, 4: 0} {
			resp, err := svc.ListTemplates(tokenCallerContext(testTemplateTenant), &platformv1.DeviceTemplateListRequest{
				Pagination: &platformv1.PaginationRequest{Page: page, PageSize: 2},
			})
			require.NoError(t, err)
			assert.Len(t, resp.GetTemplates(), want, "page %d", page)
			assert.Equal(t, uint64(5), resp.GetPagination().GetTotalItems())
			assert.Equal(t, uint32(3), resp.GetPagination().GetTotalPages())
			for _, template := range resp.GetTemplates() {
				seen = append(seen, template.GetId())
			}
		}
		assert.ElementsMatch(t, own, seen, "the pages hold each of the caller's templates once")
	})
}

func TestCreateProfileFromTemplate_OtherTenantsTemplateNotFound(t *testing.T) {
	eachTemplateTransport(t, templateSystemTenant, func(t *testing.T, transport templateTransport, svcs realTemplateServices) {
		caller := transport.caller()
		foreign := storeTenantTemplate(t, svcs, templateTenantB, "template-of-b")
		own := storeTenantTemplate(t, svcs, caller, "own")

		requireAnsweredAsUnknown(t, transport, caller, templateProfile, foreign)
		requireNoProfiles(t, svcs)

		named := transport.call(t, caller, templateProfile, templateCall{id: own.ID, tenant: templateTenantB})
		if transport.overridesNoTenant {
			require.Equal(t, codes.OK, named.class, named.text)
			profile, err := svcs.profiles.Get(context.Background(), named.id)
			require.NoError(t, err)
			assert.Equal(t, caller, profile.TenantID, "the profile is the caller's")
		} else {
			assert.Equal(t, codes.PermissionDenied, named.class, named.text)
			requireNoProfiles(t, svcs)
		}

		created := transport.call(t, caller, templateProfile, templateCall{id: own.ID})
		require.Equal(t, codes.OK, created.class, created.text)
		profile, err := svcs.profiles.Get(context.Background(), created.id)
		require.NoError(t, err)
		assert.Equal(t, caller, profile.TenantID)
	})
}

// The type of a template error decides its class, bare or wrapped, and gRPC
// and MCP answer it with the same class and the error's own words.
func TestDeviceTemplates_ErrorClassIsTyped(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"taken id", wsdevice.ErrTemplateIDTaken{ID: 7414}, codes.AlreadyExists},
		{"other tenant", wsdevice.ErrTemplateTenantForbidden{Requested: templateTenantB}, codes.PermissionDenied},
		{"caller of no tenant", wsdevice.ErrTemplateCallerRefused{}, codes.PermissionDenied},
		{"refused caller", wsdevice.ErrTemplateCallerRefused{Cause: errors.New("credential not found")}, codes.PermissionDenied},
		{"fault that says already exists", errors.New("lock file already exists"), codes.Internal},
	}
	for _, tc := range cases {
		for form, err := range map[string]error{"bare": tc.err, "wrapped": fmt.Errorf("create template: %w", tc.err)} {
			t.Run(tc.name+"/"+form, func(t *testing.T) {
				answered := status.Convert(deviceTemplateStatusError(err))
				assert.Equal(t, tc.want, answered.Code(), "gRPC")
				assert.Equal(t, err.Error(), answered.Message(), "gRPC")

				classified := classifyTemplateErr(err)
				assert.Equal(t, tc.want, mcpErrorClass(classified), "MCP")
				assert.EqualError(t, classified, err.Error(), "MCP")
				assert.ErrorIs(t, classified, tc.err, "MCP keeps the cause")
			})
		}
	}
	assert.NoError(t, deviceTemplateStatusError(nil))
	assert.NoError(t, classifyTemplateErr(nil))
}

// The webservice listener's caller is the platform token or IAM session its
// middleware verified; a request with neither is refused.
func TestDeviceTemplates_WebserviceCaller(t *testing.T) {
	svcs := newRealTemplateServices(t)
	held := wsdevice.NewTenantTemplateService(svcs.templates, templateSystemTenant, nil)
	own := storeTenantTemplate(t, svcs, templateTenantA, "template-of-a")

	bind := map[string]func(tenantID string) context.Context{
		"platform token": func(tenantID string) context.Context {
			return webiam.SetAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: tenantID})
		},
		"IAM session": func(tenantID string) context.Context {
			return webiam.SetSessionInContext(context.Background(), tenantSession{tenant: tenantID})
		},
	}
	for name, as := range bind {
		t.Run(name, func(t *testing.T) {
			got, err := held.Get(as(templateTenantA), own.ID)
			require.NoError(t, err)
			assert.Equal(t, own.ID, got.ID)
			for _, other := range []string{templateTenantB, templateSystemTenant} {
				_, err = held.Get(as(other), own.ID)
				assert.True(t, status.Code(deviceTemplateStatusError(err)) == codes.NotFound, "%s: %v", other, err)
			}
			var refused wsdevice.ErrTemplateCallerRefused
			_, err = held.Get(as(""), own.ID)
			require.ErrorAs(t, err, &refused, "a caller of no tenant")
		})
	}
	var refused wsdevice.ErrTemplateCallerRefused
	_, err := held.Get(context.Background(), own.ID)
	require.ErrorAs(t, err, &refused)
}
