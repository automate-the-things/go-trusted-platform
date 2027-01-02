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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/dao"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	wsdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	webiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// The entity types templates and profiles are stored under.
const (
	storedTemplates = "DeviceTemplate"
	storedProfiles  = "DeviceProfile"
)

// rowsKV serves the SDK's key-value calls from rows. afterRead, when set,
// runs between a read and the answer to it.
type rowsKV struct {
	quicbaassdk.KVClient
	rows      *quicbaas.MockStorage
	afterRead func(entityType string, id uint64)
}

func (kv *rowsKV) Get(ctx context.Context, req *service.GetRequest) (*service.GetResponse, error) {
	data, found, err := kv.rows.Get(ctx, req.EntityType, req.ID, req.ShardID)
	if err != nil {
		return nil, err
	}
	if kv.afterRead != nil {
		kv.afterRead(req.EntityType, req.ID)
	}
	return &service.GetResponse{ID: req.ID, Data: data, Found: found}, nil
}

func (kv *rowsKV) Put(ctx context.Context, req *service.PutRequest) (*service.PutResponse, error) {
	if err := kv.rows.Put(ctx, req.EntityType, req.ID, req.Data, req.ShardID); err != nil {
		return nil, err
	}
	return &service.PutResponse{ID: req.ID}, nil
}

func (kv *rowsKV) List(ctx context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	found, next, err := kv.rows.List(ctx, req.EntityType, req.PageSize, req.PageToken, req.ShardID)
	if err != nil {
		return nil, err
	}
	return &service.ListResponse{Entities: found, NextPageToken: next}, nil
}

// rowsSDK is an SDK client that has nothing but its key-value calls.
type rowsSDK struct {
	quicbaassdk.Client
	kv *rowsKV
}

func (c rowsSDK) KV() quicbaassdk.KVClient { return c.kv }

// oneDAOSet gives every service the same DAOs, as the storage factory does.
type oneDAOSet struct {
	devices   dao.DeviceDAO
	profiles  dao.DeviceProfileDAO
	templates dao.DeviceTemplateDAO
}

func (s oneDAOSet) DeviceDAO() (dao.DeviceDAO, error)                 { return s.devices, nil }
func (s oneDAOSet) DeviceProfileDAO() (dao.DeviceProfileDAO, error)   { return s.profiles, nil }
func (s oneDAOSet) DeviceTemplateDAO() (dao.DeviceTemplateDAO, error) { return s.templates, nil }

// rowsStore is a store whose rows a test reads and writes directly.
type rowsStore struct {
	rows *quicbaas.MockStorage
	kv   *rowsKV
	ds   *device.Datastore
}

func newRowsStore(t *testing.T) rowsStore {
	t.Helper()
	rows := quicbaas.NewMockStorage()
	require.NoError(t, rows.Start(context.Background()))
	kv := &rowsKV{rows: rows}
	storage, err := quicbaas.NewSDKStorage(rowsSDK{kv: kv})
	require.NoError(t, err)
	require.NoError(t, storage.Start(context.Background()))
	logger := logging.DefaultLogger()
	return rowsStore{rows: rows, kv: kv, ds: device.NewDatastoreWithDAOs(storage, oneDAOSet{
		devices:   quicbaas.NewDeviceDAO(storage, logger),
		profiles:  quicbaas.NewDeviceProfileDAO(storage, logger),
		templates: quicbaas.NewDeviceTemplateDAO(storage, logger),
	}, logger)}
}

// services builds a pair of services on the store. Each caller gets its own,
// as the daemon and the webservice do.
func (s rowsStore) services(t *testing.T) realTemplateServices {
	t.Helper()
	profiles, err := device.NewProfileService(s.ds)
	require.NoError(t, err)
	templates, err := device.NewTemplateService(s.ds)
	require.NoError(t, err)
	return realTemplateServices{profiles: profiles, templates: templates}
}

// row returns the stored bytes of one record.
func (s rowsStore) row(t *testing.T, entityType string, id uint64) string {
	t.Helper()
	data, found := s.rows.GetAllData(entityType)[id]
	require.True(t, found, "%s %d is not stored", entityType, id)
	return string(data)
}

// damage stores a record of tenantID that does not decode.
func (s rowsStore) damage(entityType string, id uint64, tenantID string) {
	s.rows.SetData(entityType, id, fmt.Appendf(nil, `{"id":%d,"tenant_id":%q,"name":7}`, id, tenantID))
}

// eachRowsTransport runs check on every transport, each over its own store.
func eachRowsTransport(t *testing.T, check func(*testing.T, templateTransport, realTemplateServices, rowsStore)) {
	t.Helper()
	names := templateTransportsOver(t, templateSystemTenant, newRowsStore(t).services(t))
	for i := range names {
		t.Run(names[i].name, func(t *testing.T) {
			store := newRowsStore(t)
			svcs := store.services(t)
			check(t, templateTransportsOver(t, templateSystemTenant, svcs)[i], svcs, store)
		})
	}
}

// picksIDs reports whether requests of the transport pick the ID of what they
// create. The MCP tools have no argument for it.
func picksIDs(transport templateTransport) bool { return transport.name != "MCP" }

// storedVictim stores a profile of tenant B with every kind of field set.
func storedVictim(t *testing.T, svcs realTemplateServices) *entities.DeviceProfile {
	t.Helper()
	profile := &entities.DeviceProfile{
		ID: device.NewID(), TenantID: templateTenantB, Name: "of-b", Model: "model-b",
		Role: entities.DeviceRoleGateway, EKSerial: "0b0b", MACAddress: "52:54:00:00:00:0b",
		MatchRules: &entities.ProfileMatchRules{MACPrefix: "52:54:00"},
		BMC:        &entities.BMCConfig{Address: "192.0.2.11", Username: "operator", Protocol: "redfish"},
	}
	require.NoError(t, svcs.profiles.Save(context.Background(), profile))
	return profile
}

// A profile built from a template under an ID another tenant's profile has is
// refused, and that profile stays as it is stored. The caller's own profile
// may be written again.
func TestProfileFromTemplate_PickedIDStaysInTheTenant(t *testing.T) {
	eachRowsTransport(t, func(t *testing.T, transport templateTransport, svcs realTemplateServices, store rowsStore) {
		if !picksIDs(transport) {
			return
		}
		template := storeTenantTemplate(t, svcs, transport.caller(), "own-template")
		victim := storedVictim(t, svcs)
		before := store.row(t, storedProfiles, victim.ID)

		refused := transport.call(t, transport.caller(), templateProfile, templateCall{id: template.ID, profile: victim.ID})
		assert.Equal(t, codes.AlreadyExists, refused.class, refused.text)
		assert.Equal(t, before, store.row(t, storedProfiles, victim.ID))
		assert.Len(t, store.rows.GetAllData(storedProfiles), 1, "a refused request stored a profile")

		own := device.NewID()
		for range 2 {
			answer := transport.call(t, transport.caller(), templateProfile, templateCall{id: template.ID, profile: own})
			require.Equal(t, codes.OK, answer.class, answer.text)
			assert.Equal(t, own, answer.id)
			assert.Equal(t, transport.caller(), answer.tenant)
		}
	})
}

// A store that does not answer, or a record that does not decode, on the read
// before a save is an internal fault, and nothing is written.
func TestDeviceTemplates_FailedReadBeforeASaveIsAFault(t *testing.T) {
	eachRowsTransport(t, func(t *testing.T, transport templateTransport, svcs realTemplateServices, store rowsStore) {
		caller := transport.caller()
		template := storeTenantTemplate(t, svcs, caller, "own-template")
		damaged := device.NewID()
		store.damage(storedTemplates, damaged, caller)
		damagedProfile := device.NewID()
		store.damage(storedProfiles, damagedProfile, caller)
		templates, profiles := store.rows.GetAllData(storedTemplates), store.rows.GetAllData(storedProfiles)

		requireFault := func(what, verb string, req templateCall) {
			t.Helper()
			answer := transport.call(t, caller, verb, req)
			assert.Equal(t, codes.Internal, answer.class, "%s, %s: %s", what, verb, answer.text)
			assert.Equal(t, templates, store.rows.GetAllData(storedTemplates), "%s, %s", what, verb)
			assert.Equal(t, profiles, store.rows.GetAllData(storedProfiles), "%s, %s", what, verb)
		}
		for _, verb := range []string{templateUpdate, templateProfile, templateDelete} {
			requireFault("damaged template", verb, templateCall{id: damaged, name: "written"})
		}
		if picksIDs(transport) {
			requireFault("damaged template", templateCreate, templateCall{id: damaged, name: "written"})
			requireFault("damaged profile", templateProfile, templateCall{id: template.ID, profile: damagedProfile})
		}

		store.rows.GetError = errors.New("store does not answer")
		for _, verb := range []string{templateCreate, templateUpdate, templateProfile, templateDelete} {
			requireFault("no answer", verb, templateCall{id: template.ID, name: "written"})
		}
	})
}

// A damaged record of another tenant fails neither the list nor the count of
// a tenant, and is in neither.
func TestDeviceTemplates_ListIsNotFailedByAnotherTenantsRecord(t *testing.T) {
	eachRowsTransport(t, func(t *testing.T, transport templateTransport, svcs realTemplateServices, store rowsStore) {
		own := storeTenantTemplate(t, svcs, transport.caller(), "own-template")
		store.damage(storedTemplates, device.NewID(), templateTenantB)
		store.rows.SetData(storedTemplates, device.NewID(), []byte("not a record"))

		answer := transport.call(t, transport.caller(), templateList, templateCall{})
		require.Equal(t, codes.OK, answer.class, answer.text)
		assert.Equal(t, []uint64{own.ID}, answer.ids)
		assert.Equal(t, 1, answer.total)
	})
}

// A lookup by name for the system tenant answers the lowest ID among its own
// templates and the ones stored without a tenant.
func TestDeviceTemplates_NameLookupAnswersTheLowestID(t *testing.T) {
	const name = "shared-name"
	for want, owners := range map[uint64]map[uint64]string{
		20: {10: templateTenantA, 20: "", 30: templateSystemTenant},
		21: {11: templateTenantB, 21: templateSystemTenant, 31: ""},
	} {
		eachRowsTransport(t, func(t *testing.T, transport templateTransport, svcs realTemplateServices, _ rowsStore) {
			if !transport.serves(templateFind) {
				return
			}
			for id, owner := range owners {
				require.NoError(t, svcs.templates.Save(context.Background(), &entities.DeviceTemplate{
					ID: id, TenantID: owner, Name: name, Role: entities.DeviceRoleEdge,
				}))
			}
			answer := transport.call(t, templateSystemTenant, templateFind, templateCall{name: name})
			require.Equal(t, codes.OK, answer.class, answer.text)
			assert.Equal(t, want, answer.id)
		})
	}
}

// webserviceTemplates serves the webservice's template handler over services
// of its own on store, at the paths the daemon's REST server has it.
func webserviceTemplates(t *testing.T, store rowsStore) *RESTServer {
	t.Helper()
	svcs := store.services(t)
	handler := wsdevice.NewTemplateHandler(logging.DefaultLogger(), response.NewResponseWriter(logging.DefaultLogger(), nil),
		wsdevice.NewTenantTemplateService(svcs.templates, templateSystemTenant, nil), svcs.profiles, nil)
	router := mux.NewRouter()
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantID := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			next.ServeHTTP(w, r.WithContext(webiam.SetAuthorizedContext(r.Context(),
				&platformtoken.AuthorizedContext{TenantID: tenantID})))
		})
	})
	router.HandleFunc("/api/v1/device/templates", handler.CreateTemplate).Methods(http.MethodPost)
	router.HandleFunc("/api/v1/device/templates/{id}", handler.GetTemplate).Methods(http.MethodGet)
	router.HandleFunc("/api/v1/device/templates/{id}/create-profile", handler.CreateProfileFromTemplate).Methods(http.MethodPost)
	return &RESTServer{router: router}
}

// guardAwaited reports whether a goroutine waits for a DAO's write guard.
func guardAwaited(buf []byte) bool {
	for _, stack := range bytes.Split(buf[:runtime.Stack(buf, true)], []byte("\n\n")) {
		if bytes.Contains(stack, []byte("(*writeGuard).Exclusive")) && bytes.Contains(stack, []byte("RWMutex).Lock")) {
			return true
		}
	}
	return false
}

// The daemon and the webservice each build their services on one store. Of two
// creates of one free ID, one through each, the second reads the ID only after
// the first has written it: a profile ID goes to one of them, and a template
// ID gives each its own record.
func TestDeviceTemplates_CheckAndWriteAreOneStepAcrossServices(t *testing.T) {
	const wanted = uint64(4242)
	for _, tc := range []struct {
		verb, entityType string
		second           codes.Code
		records          int
	}{
		{templateProfile, storedProfiles, codes.AlreadyExists, 1},
		{templateCreate, storedTemplates, codes.OK, 2},
	} {
		t.Run(tc.verb, func(t *testing.T) {
			store := newRowsStore(t)
			svcs := store.services(t)
			grpcService := NewDeviceGRPCService(newMockDeviceService(), svcs.profiles, nil,
				WithDeviceTemplateService(tenantDeviceTemplates(svcs.templates, templateSystemTenant)))
			webservice := webserviceTemplates(t, store)

			// request is the create of the wanted ID by a tenant.
			request := func(tenantID string) templateCall {
				if tc.verb == templateCreate {
					return templateCall{id: wanted, name: "of-" + tenantID}
				}
				return templateCall{id: storeTenantTemplate(t, svcs, tenantID, "of-"+tenantID).ID, profile: wanted}
			}
			ofA, ofB := request(templateTenantA), request(templateTenantB)
			stored := len(store.rows.GetAllData(tc.entityType))

			// The first read of the ID is held until a second one comes, or
			// until the second caller waits for the first or is answered.
			reads, release := make(chan struct{}, 64), make(chan struct{})
			firstRead := make(chan struct{})
			hold := make(chan struct{}, 1)
			hold <- struct{}{}
			store.kv.afterRead = func(entityType string, id uint64) {
				if entityType != tc.entityType || id != wanted {
					return
				}
				select {
				case <-hold:
					close(firstRead)
					<-release
				default:
					reads <- struct{}{}
				}
			}

			first := make(chan templateAnswer, 1)
			go func() {
				first <- callTemplateGRPC(tokenCallerContext(templateTenantA), localDeviceClient{grpcService}, tc.verb, ofA)
			}()
			<-firstRead
			answered := make(chan struct{})
			go func() {
				defer close(release)
				buf := make([]byte, 4<<20)
				for !guardAwaited(buf) {
					select {
					case <-reads:
						return
					case <-answered:
						return
					default:
						runtime.Gosched()
					}
				}
			}()
			second := callTemplateREST(t, webservice, templateTenantB, tc.verb, ofB)
			close(answered)
			answerA := <-first

			assert.Equal(t, codes.OK, answerA.class, answerA.text)
			assert.Equal(t, tc.second, second.class, second.text)
			assert.Len(t, store.rows.GetAllData(tc.entityType), stored+tc.records)
			assert.Contains(t, store.row(t, tc.entityType, wanted), templateTenantA, "the first caller's record")
			if tc.verb == templateCreate {
				own := callTemplateREST(t, webservice, templateTenantB, templateGet, templateCall{id: wanted})
				assert.Equal(t, wanted, own.id)
				assert.Equal(t, templateTenantB, own.tenant)
			}
		})
	}
}

// The management controller of the write-only field tests. Its password is
// controllerAccess.
const (
	controllerAddress = "192.0.2.9"
	controllerAccess  = "kept-in-the-store-only"
)

func controllerMessage(password string) *platformv1.BMCConfig {
	return &platformv1.BMCConfig{
		Address: controllerAddress, Port: 443, Username: "operator", Password: password, Protocol: "redfish",
	}
}

func messageWithController(id uint64, name string, controller *platformv1.BMCConfig) *platformv1.DeviceTemplate {
	return &platformv1.DeviceTemplate{Id: id, Name: name, Role: platformv1.DeviceRole_DEVICE_ROLE_EDGE, Bmc: controller}
}

// storedController is the controller of the template stored under id.
func storedController(t *testing.T, svcs realTemplateServices, id uint64) *entities.BMCConfig {
	t.Helper()
	stored, err := svcs.templates.Get(context.Background(), id)
	require.NoError(t, err)
	require.NotNil(t, stored.BMC)
	return stored.BMC
}

// No reply to a template request holds the stored controller password, and an
// update that leaves it out keeps it for the same account of the same
// controller only.
func TestDeviceTemplates_ControllerPasswordIsWriteOnly(t *testing.T) {
	ctx := tokenCallerContext(templateTenantA)
	grpcReply := func(t *testing.T, msg proto.Message, err error) []byte {
		t.Helper()
		require.NoError(t, err)
		raw, err := proto.Marshal(msg)
		require.NoError(t, err)
		return raw
	}
	const id = uint64(77)
	for name, sender := range map[string]func(realTemplateServices) func(t *testing.T, verb string, template *platformv1.DeviceTemplate) []byte{
		"gRPC": func(svcs realTemplateServices) func(*testing.T, string, *platformv1.DeviceTemplate) []byte {
			rpcs := NewDeviceGRPCService(newMockDeviceService(), svcs.profiles, nil,
				WithDeviceTemplateService(tenantDeviceTemplates(svcs.templates, templateSystemTenant)))
			return func(t *testing.T, verb string, template *platformv1.DeviceTemplate) []byte {
				t.Helper()
				switch verb {
				case templateCreate:
					resp, err := rpcs.CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{Template: template})
					return grpcReply(t, resp, err)
				case templateGet:
					resp, err := rpcs.GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: template.GetId()})
					return grpcReply(t, resp, err)
				case templateList:
					resp, err := rpcs.ListTemplates(ctx, &platformv1.DeviceTemplateListRequest{})
					return grpcReply(t, resp, err)
				default:
					resp, err := rpcs.UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{Template: template})
					return grpcReply(t, resp, err)
				}
			}
		},
		"QUIC": func(svcs realTemplateServices) func(*testing.T, string, *platformv1.DeviceTemplate) []byte {
			handler := newTestQUICServiceHandler(logging.DefaultLogger(),
				WithQUICDeviceService(newMockDeviceService()),
				WithQUICDeviceProfileService(svcs.profiles),
				WithQUICDeviceTemplateService(tenantDeviceTemplates(svcs.templates, templateSystemTenant)))
			return func(t *testing.T, verb string, template *platformv1.DeviceTemplate) []byte {
				t.Helper()
				subOp, msg := quicwire.DeviceSubTemplateUpdate, any(&platformv1.DeviceTemplateUpdateRequest{Template: template})
				switch verb {
				case templateCreate:
					subOp, msg = quicwire.DeviceSubTemplateCreate, &platformv1.DeviceTemplateCreateRequest{Template: template}
				case templateGet:
					subOp, msg = quicwire.DeviceSubTemplateGet, &platformv1.DeviceTemplateGetRequest{Id: template.GetId()}
				case templateList:
					subOp, msg = quicwire.DeviceSubTemplateList, &platformv1.DeviceTemplateListRequest{}
				}
				resp := handler.HandleRequest(ctx, encodeQUICCategoryRequest(t, quicwire.OpProvisioningCategory, subOp, msg))
				require.Equal(t, quicwire.StatusOK, resp.Status, "%s", resp.Payload)
				return resp.Payload
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			svcs := newRealTemplateServices(t)
			send := sender(svcs)
			require.NotContains(t, string(send(t, templateCreate, messageWithController(id, "edge", controllerMessage(controllerAccess)))), controllerAccess)
			require.Equal(t, controllerAccess, storedController(t, svcs, id).Password)

			for _, verb := range []string{templateGet, templateList, templateUpdate} {
				reply := string(send(t, verb, messageWithController(id, "renamed", controllerMessage(""))))
				assert.Contains(t, reply, controllerAddress, "%s shows the controller", verb)
				assert.NotContains(t, reply, controllerAccess, "%s", verb)
				assert.Equal(t, controllerAccess, storedController(t, svcs, id).Password, "after %s", verb)
			}

			moved := controllerMessage("")
			moved.Address = "192.0.2.10"
			send(t, templateUpdate, messageWithController(id, "moved", moved))
			assert.Empty(t, storedController(t, svcs, id).Password, "the password follows its controller only")
		})
	}

	t.Run("MCP", func(t *testing.T) {
		svcs := newRealTemplateServices(t)
		registry := mcp.NewToolRegistry(NewMCPServiceProvider(&MCPServiceProviderConfig{
			DeviceProfileService:  svcs.profiles,
			DeviceTemplateService: tenantDeviceTemplates(svcs.templates, templateSystemTenant),
		}), logging.DefaultLogger())
		require.NoError(t, svcs.templates.Save(context.Background(), &entities.DeviceTemplate{
			ID: id, TenantID: templateTenantA, Name: "edge", Role: entities.DeviceRoleEdge,
			BMC: &entities.BMCConfig{Address: controllerAddress, Username: "operator", Password: controllerAccess, Protocol: "redfish"},
		}))
		for _, call := range []struct {
			tool  string
			args  map[string]interface{}
			shows bool
		}{
			{"device_template_create", map[string]interface{}{"name": "second"}, false},
			{"device_template_get", map[string]interface{}{"id": "77"}, true},
			{"device_template_list", map[string]interface{}{}, true},
			{"device_template_update", map[string]interface{}{"id": "77", "name": "renamed"}, false},
		} {
			result, err := registry.ExecuteTool(ctx, call.tool, call.args)
			require.NoError(t, err, call.tool)
			raw, err := json.Marshal(result)
			require.NoError(t, err, call.tool)
			assert.Equal(t, call.shows, bytes.Contains(raw, []byte(controllerAddress)), "%s shows the controller", call.tool)
			assert.NotContains(t, string(raw), controllerAccess, call.tool)
		}
	})
}
