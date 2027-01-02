//go:build integration

package device

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// missingTemplateID names no template on the daemon.
const missingTemplateID = 999999999

// templateCallTimeout bounds one call of the two-tenant suite.
const templateCallTimeout = 30 * time.Second

// templateParty is one caller of the template verbs: the tenant its credential
// is bound to and the SDK client that carries the credential.
type templateParty struct {
	tenant string
	client platform.Client
}

// TestDeviceTemplatesTwoTenants_MultiProtocol drives the device template verbs
// from two tenants of one daemon. A template belongs to its creator's tenant,
// and to every other caller, the system tenant's administrator included, it is
// answered as an ID nobody stored.
func TestDeviceTemplatesTwoTenants_MultiProtocol(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	ensureTemplateTenant(t, ctx, helpers.ForeignTenantID)

	transports := []struct {
		name string
		opts func(*tls.Config) []platform.Option
	}{
		{"gRPC", func(cfg *tls.Config) []platform.Option {
			return []platform.Option{
				platform.WithOnlyProtocol(platform.ProtocolGRPC),
				platform.WithGRPCAddr(GetGRPCEndpoint()),
				platform.WithTLSConfig(cfg),
			}
		}},
		{"REST", func(cfg *tls.Config) []platform.Option {
			return []platform.Option{
				platform.WithOnlyProtocol(platform.ProtocolREST),
				platform.WithRESTAddr(GetRESTEndpoint()),
				platform.WithTLSConfig(cfg),
			}
		}},
		{"QUIC", func(cfg *tls.Config) []platform.Option {
			return []platform.Option{
				platform.WithOnlyProtocol(platform.ProtocolQUIC),
				platform.WithQUICAddr(GetQUICEndpoint()),
				platform.WithTLSConfig(cfg),
			}
		}},
		{"MCP", func(cfg *tls.Config) []platform.Option {
			return []platform.Option{
				platform.WithOnlyProtocol(platform.ProtocolMCP),
				platform.WithMCPAddr(GetMCPEndpoint()),
				platform.WithTLSConfig(cfg),
			}
		}},
	}
	for _, tr := range transports {
		t.Run(tr.name, func(t *testing.T) {
			system := connectTemplateParty(t, ctx, helpers.HarnessTenantID, tr.opts(helpers.TLSConfigOrInsecure())...)
			tenant := connectTemplateParty(t, ctx, helpers.ForeignTenantID, tr.opts(helpers.TenantTLSConfig())...)

			t.Run("the system administrator and a tenant's template", func(t *testing.T) {
				testTemplateOfAnotherTenant(t, ctx, tenant, system)
			})
			t.Run("a tenant and the system tenant's template", func(t *testing.T) {
				testTemplateOfAnotherTenant(t, ctx, system, tenant)
			})
		})
	}

	t.Run("Unix", func(t *testing.T) {
		// The Unix socket carries the local operator only, who acts in the
		// system tenant; the other tenant's caller connects over gRPC.
		operator := connectTemplateParty(t, ctx, helpers.HarnessTenantID,
			platform.WithOnlyProtocol(platform.ProtocolUnix),
			platform.WithUnixSocket(GetSocketPath()))
		tenant := connectTemplateParty(t, ctx, helpers.ForeignTenantID,
			platform.WithOnlyProtocol(platform.ProtocolGRPC),
			platform.WithGRPCAddr(GetGRPCEndpoint()),
			platform.WithTLSConfig(helpers.TenantTLSConfig()))

		t.Run("the operator and a tenant's template", func(t *testing.T) {
			testTemplateOfAnotherTenant(t, ctx, tenant, operator)
		})
		t.Run("a tenant and the operator's template", func(t *testing.T) {
			testTemplateOfAnotherTenant(t, ctx, operator, tenant)
		})
	})

	t.Run("REST lookup by name", func(t *testing.T) {
		tenant := connectTemplateParty(t, ctx, helpers.ForeignTenantID,
			platform.WithOnlyProtocol(platform.ProtocolREST),
			platform.WithRESTAddr(GetRESTEndpoint()),
			platform.WithTLSConfig(helpers.TenantTLSConfig()))
		testTemplateNameOfAnotherTenant(t, ctx, tenant)
	})

	t.Run("REST seeder routes", func(t *testing.T) {
		testSeederRoutesOfTwoTenants(t, ctx)
	})
}

// testTemplateOfAnotherTenant creates a template as owner and drives every
// verb at it as other, then again as owner.
func testTemplateOfAnotherTenant(t *testing.T, ctx context.Context, owner, other templateParty) {
	template := createTenantTemplate(t, ctx, owner)
	assert.Equal(t, owner.tenant, template.GetTenantId(), "a template records its creator's tenant")

	verbs := []struct {
		name string
		call func(party templateParty, id uint64) error
	}{
		{"get", func(party templateParty, id uint64) error {
			_, err := party.client.Device().GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: id})
			return err
		}},
		{"update", func(party templateParty, id uint64) error {
			_, err := party.client.Device().UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{
				Template: &platformv1.DeviceTemplate{Id: id, Name: template.GetName(), Description: "changed"},
			})
			return err
		}},
		{"create-profile", func(party templateParty, id uint64) error {
			_, err := party.client.Device().CreateProfileFromTemplate(ctx, &platformv1.CreateProfileFromTemplateRequest{
				TemplateId: id,
				Overrides:  &platformv1.DeviceProfile{Name: GenerateTestProfileName(uuid.NewString())},
			})
			return err
		}},
		{"delete", func(party templateParty, id uint64) error {
			_, err := party.client.Device().DeleteTemplate(ctx, &platformv1.DeviceTemplateDeleteRequest{Id: id})
			return err
		}},
	}
	for _, verb := range verbs {
		t.Run(verb.name, func(t *testing.T) {
			foreign := verb.call(other, template.GetId())
			unknown := verb.call(other, missingTemplateID)
			require.Equal(t, codes.NotFound, status.Code(unknown), "an unknown ID: %v", unknown)
			require.Equal(t, codes.NotFound, status.Code(foreign), "another tenant's template: %v", foreign)
			assert.Equal(t, withoutTemplateID(unknown, missingTemplateID), withoutTemplateID(foreign, template.GetId()))
		})
	}

	t.Run("create and update naming the other tenant", func(t *testing.T) {
		_, err := other.client.Device().CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{
			Template: &platformv1.DeviceTemplate{
				TenantId: owner.tenant,
				Name:     GenerateTestTemplateName(uuid.NewString()),
				Role:     platformv1.DeviceRole_DEVICE_ROLE_SERVER,
			},
		})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "create: %v", err)

		_, err = owner.client.Device().UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{
			Template: &platformv1.DeviceTemplate{Id: template.GetId(), TenantId: other.tenant, Name: template.GetName()},
		})
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "update: %v", err)
	})

	t.Run("list", func(t *testing.T) {
		assert.Contains(t, listTemplateIDs(t, ctx, owner), template.GetId())
		assert.NotContains(t, listTemplateIDs(t, ctx, other), template.GetId())
	})

	t.Run("the owner keeps every verb", func(t *testing.T) {
		got, err := owner.client.Device().GetTemplate(ctx, &platformv1.DeviceTemplateGetRequest{Id: template.GetId()})
		require.NoError(t, err)
		assert.Equal(t, template.GetDescription(), got.GetTemplate().GetDescription())

		updated, err := owner.client.Device().UpdateTemplate(ctx, &platformv1.DeviceTemplateUpdateRequest{
			Template: &platformv1.DeviceTemplate{
				Id:          template.GetId(),
				Name:        template.GetName(),
				Description: "changed by its owner",
				Role:        platformv1.DeviceRole_DEVICE_ROLE_SERVER,
			},
		})
		require.NoError(t, err)
		assert.Equal(t, owner.tenant, updated.GetTemplate().GetTenantId())

		created, err := owner.client.Device().CreateProfileFromTemplate(ctx, &platformv1.CreateProfileFromTemplateRequest{
			TemplateId: template.GetId(),
			Overrides:  &platformv1.DeviceProfile{Name: GenerateTestProfileName(uuid.NewString())},
		})
		require.NoError(t, err)
		t.Cleanup(func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), templateCallTimeout)
			defer cancel()
			_, err := owner.client.Device().DeleteProfile(cleanupCtx, &platformv1.DeleteProfileRequest{Id: created.GetProfile().GetId()})
			assert.NoError(t, err, "delete the profile")
		})
		assert.Equal(t, owner.tenant, created.GetProfile().GetTenantId())
	})
}

// testTemplateNameOfAnotherTenant looks owner's template up by name over REST,
// the one transport with that verb.
func testTemplateNameOfAnotherTenant(t *testing.T, ctx context.Context, owner templateParty) {
	template := createTenantTemplate(t, ctx, owner)
	missingName := GenerateTestTemplateName(uuid.NewString())

	system := helpers.NewHTTPClient(templateCallTimeout)
	foreignCode, foreignBody := getTemplateByName(t, ctx, system, template.GetName())
	unknownCode, unknownBody := getTemplateByName(t, ctx, system, missingName)
	require.Equal(t, http.StatusNotFound, unknownCode, unknownBody)
	require.Equal(t, http.StatusNotFound, foreignCode, foreignBody)
	assert.Equal(t,
		strings.ReplaceAll(unknownBody, missingName, "<name>"),
		strings.ReplaceAll(foreignBody, template.GetName(), "<name>"))

	ownCode, ownBody := getTemplateByName(t, ctx, helpers.NewTenantHTTPClient(templateCallTimeout), template.GetName())
	require.Equal(t, http.StatusOK, ownCode, ownBody)
	assert.Contains(t, ownBody, template.GetName())
}

func getTemplateByName(t *testing.T, ctx context.Context, client *http.Client, name string) (int, string) {
	t.Helper()
	endpoint := helpers.RESTBaseURL(GetRESTEndpoint()) + "/api/v1/device/templates/name/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// testSeederRoutesOfTwoTenants drives the seeder's two plural routes as the
// system tenant and as another tenant. Each acts in its caller's tenant: the
// other tenant's template is an unknown ID, an upload of the same role leaves
// it as it is, and a hostname whose profile the other tenant has is a conflict.
func testSeederRoutesOfTwoTenants(t *testing.T, ctx context.Context) {
	const role = "iot"
	system := helpers.NewHTTPClient(templateCallTimeout)
	tenant := helpers.NewTenantHTTPClient(templateCallTimeout)
	upload := map[string]any{"role": role, "template": map[string]any{"domain": "two-tenants.test"}}
	profile := map[string]any{"hostname": GenerateTestProfileName(uuid.NewString()), "role": role}

	code, templateID := postSeederRoute(t, ctx, system, seederTemplatesPath, upload)
	require.Equal(t, http.StatusCreated, code, "the system tenant uploads the template")
	templatePath := "/api/v1/device/templates/" + templateID
	deleteOnCleanup(t, system, templatePath)
	createProfile := seederTemplatesPath + "/" + templateID + "/create-profile"
	_, templateBefore := callREST(t, ctx, system, http.MethodGet, templatePath, nil)

	code, _ = postSeederRoute(t, ctx, tenant, createProfile, profile)
	require.Equal(t, http.StatusNotFound, code, "the other tenant uses the system tenant's template")

	code, tenantTemplateID := postSeederRoute(t, ctx, tenant, seederTemplatesPath, upload)
	require.Equal(t, http.StatusCreated, code, "the other tenant uploads a template of the same role")
	deleteOnCleanup(t, tenant, "/api/v1/device/templates/"+tenantTemplateID)
	assert.Equal(t, templateID, tenantTemplateID, "the ID of a role template comes from its role")
	code, templateAfter := callREST(t, ctx, system, http.MethodGet, templatePath, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, templateBefore, templateAfter, "the system tenant's template is unchanged")

	code, profileID := postSeederRoute(t, ctx, system, createProfile, profile)
	require.Equal(t, http.StatusCreated, code, "the system tenant creates the profile")
	profilePath := "/api/v1/device/profiles/" + profileID
	deleteOnCleanup(t, system, profilePath)
	_, profileBefore := callREST(t, ctx, system, http.MethodGet, profilePath, nil)

	code, _ = postSeederRoute(t, ctx, tenant, createProfile, profile)
	require.Equal(t, http.StatusConflict, code, "the other tenant creates a profile of the same hostname")
	code, profileAfter := callREST(t, ctx, system, http.MethodGet, profilePath, nil)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, profileBefore, profileAfter, "the system tenant's profile is unchanged")
	code, _ = callREST(t, ctx, tenant, http.MethodGet, profilePath, nil)
	assert.Equal(t, http.StatusNotFound, code, "the other tenant reads the system tenant's profile")
}

// seederTemplatesPath is the bootstrap seeder's template upload route.
const seederTemplatesPath = "/api/v1/platform/devices/templates"

// postSeederRoute posts body to a seeder route and returns the status and,
// for a 201, the ID of the stored record.
func postSeederRoute(t *testing.T, ctx context.Context, client *http.Client, path string, body any) (int, string) {
	t.Helper()
	encoded, err := json.Marshal(body)
	require.NoError(t, err)
	code, reply := callREST(t, ctx, client, http.MethodPost, path, encoded)
	if code != http.StatusCreated {
		return code, ""
	}
	var envelope struct {
		Payload struct {
			ID string `json:"id"`
		} `json:"payload"`
	}
	require.NoError(t, json.Unmarshal([]byte(reply), &envelope), "reply of %s: %s", path, reply)
	require.NotEmpty(t, envelope.Payload.ID, "reply of %s: %s", path, reply)
	return code, envelope.Payload.ID
}

// callREST sends one request to the REST listener and returns the status and
// the body of its reply.
func callREST(t *testing.T, ctx context.Context, client *http.Client, method, path string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, helpers.RESTBaseURL(GetRESTEndpoint())+path, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	reply, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(reply)
}

// deleteOnCleanup removes the record at path, as its owner, when t ends.
func deleteOnCleanup(t *testing.T, owner *http.Client, path string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), templateCallTimeout)
		defer cancel()
		code, reply := callREST(t, ctx, owner, http.MethodDelete, path, nil)
		assert.Less(t, code, http.StatusMultipleChoices, "delete %s: %s", path, reply)
	})
}

// createTenantTemplate stores a template as party without naming a tenant and
// deletes it when the test ends.
func createTenantTemplate(t *testing.T, ctx context.Context, party templateParty) *platformv1.DeviceTemplate {
	t.Helper()
	created, err := party.client.Device().CreateTemplate(ctx, &platformv1.DeviceTemplateCreateRequest{
		Template: &platformv1.DeviceTemplate{
			Name:        GenerateTestTemplateName(uuid.NewString()),
			Description: "a template of " + party.tenant,
			Role:        platformv1.DeviceRole_DEVICE_ROLE_SERVER,
		},
	})
	require.NoError(t, err, "create a template in %q", party.tenant)
	template := created.GetTemplate()
	require.NotZero(t, template.GetId())
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), templateCallTimeout)
		defer cancel()
		_, err := party.client.Device().DeleteTemplate(cleanupCtx, &platformv1.DeviceTemplateDeleteRequest{Id: template.GetId()})
		assert.NoError(t, err, "the owner deletes the template")
	})
	return template
}

// listTemplateIDs reads every page of party's template list and requires each
// entry to be of party's tenant.
func listTemplateIDs(t *testing.T, ctx context.Context, party templateParty) []uint64 {
	t.Helper()
	const pageSize = 50
	var ids []uint64
	for page := uint32(1); ; page++ {
		resp, err := party.client.Device().ListTemplates(ctx, &platformv1.DeviceTemplateListRequest{
			Pagination: &platformv1.PaginationRequest{Page: page, PageSize: pageSize},
		})
		require.NoError(t, err)
		for _, template := range resp.GetTemplates() {
			assert.Equal(t, party.tenant, template.GetTenantId(), "template %d", template.GetId())
			ids = append(ids, template.GetId())
		}
		if len(resp.GetTemplates()) < pageSize {
			return ids
		}
	}
}

// withoutTemplateID is err's text with the template ID it names replaced, so
// two answers can be compared.
func withoutTemplateID(err error, id uint64) string {
	return strings.ReplaceAll(fmt.Sprint(err), strconv.FormatUint(id, 10), "<id>")
}

func connectTemplateParty(t *testing.T, ctx context.Context, tenant string, opts ...platform.Option) templateParty {
	t.Helper()
	client, err := platform.Connect(ctx, platform.NewOptions(opts...))
	require.NoError(t, err, "connect as %q", tenant)
	t.Cleanup(func() {
		assert.NoError(t, client.Close(), "close the client of %q", tenant)
	})
	return templateParty{tenant: tenant, client: client}
}

// ensureTemplateTenant creates the IAM tenant tenantID as the local operator.
// A tenant that exists is reused; one this run created is deleted again.
func ensureTemplateTenant(t *testing.T, ctx context.Context, tenantID string) {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+GetSocketPath(), helpers.GRPCUnixCredentials())
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })

	iam := platformv1.NewPlatformIAMServiceClient(conn)
	_, err = iam.CreateTenant(ctx, &platformv1.CreateIAMTenantRequest{Id: tenantID, Name: tenantID})
	if status.Code(err) == codes.AlreadyExists {
		return
	}
	require.NoError(t, err, "create IAM tenant %q", tenantID)
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), templateCallTimeout)
		defer cancel()
		_, err := iam.DeleteTenant(cleanupCtx, &platformv1.DeleteIAMTenantRequest{TenantId: tenantID})
		assert.NoError(t, err, "delete IAM tenant %q", tenantID)
	})
}
