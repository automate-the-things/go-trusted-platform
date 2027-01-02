package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"google.golang.org/grpc/codes"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/mcp"
	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// newMCPEABTenantFixture seeds one credential for tenant-a and one for
// tenant-b behind an MCP provider whose system tenant is "system" (#2704).
func newMCPEABTenantFixture(t *testing.T) (*MCPServiceProvider, *eab.Credential, *eab.Credential) {
	t.Helper()
	svc := newFakeEABService()
	credA, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-a"})
	if err != nil {
		t.Fatalf("seed tenant-a: %v", err)
	}
	credB, err := svc.Generate(context.Background(), eab.GenerateParams{ProfileID: 1, TenantID: "tenant-b"})
	if err != nil {
		t.Fatalf("seed tenant-b: %v", err)
	}
	p := NewMCPServiceProvider(&MCPServiceProviderConfig{
		EABService:       svc,
		EABDelivery:      &fakeEABDelivery{qrPayload: []byte("png"), url: "https://acme.example/enroll?kid=x", urlWithPath: "https://acme.example/p?kid=x"},
		PlatformTenantID: "system",
	})
	return p, credA, credB
}

// TestMCPEAB_PerCredentialToolsRefuseAnotherTenant: a caller bound to
// tenant-a gets PermissionDenied for tenant-b's credential from every MCP
// per-credential read, and its HMAC key, QR code or URL is never returned.
func TestMCPEAB_PerCredentialToolsRefuseAnotherTenant(t *testing.T) {
	p, credA, credB := newMCPEABTenantFixture(t)
	ctx := mcpCallerContext("tenant-a")

	res, err := p.EABGetCredentialQRCode(ctx, credB.ID, 0)
	requireEABCode(t, "qr tenant-b", err, codes.PermissionDenied)
	if res != nil {
		t.Fatalf("qr tenant-b returned %v", res)
	}
	res, err = p.EABGetEnrollmentURL(ctx, credB.ID, "")
	requireEABCode(t, "url tenant-b", err, codes.PermissionDenied)
	if res != nil {
		t.Fatalf("url tenant-b returned %v", res)
	}
	_, err = p.EABGetEnrollmentURL(ctx, credB.ID, "/p")
	requireEABCode(t, "url path tenant-b", err, codes.PermissionDenied)
	_, err = p.EABGetCredential(ctx, credB.ID)
	requireEABCode(t, "get tenant-b", err, codes.PermissionDenied)
	_, err = p.EABGetCredentialByKeyID(ctx, credB.KeyID)
	requireEABCode(t, "get by key tenant-b", err, codes.PermissionDenied)

	// The owning tenant keeps every read.
	if _, err := p.EABGetCredentialQRCode(ctx, credA.ID, 0); err != nil {
		t.Fatalf("qr tenant-a: %v", err)
	}
	if _, err := p.EABGetEnrollmentURL(ctx, credA.ID, ""); err != nil {
		t.Fatalf("url tenant-a: %v", err)
	}
	if _, err := p.EABGetCredential(ctx, credA.ID); err != nil {
		t.Fatalf("get tenant-a: %v", err)
	}
	if _, err := p.EABGetCredentialByKeyID(ctx, credA.KeyID); err != nil {
		t.Fatalf("get by key tenant-a: %v", err)
	}
}

// TestMCPEAB_DispatchRefusesAnotherTenant drives the two secret-delivery
// tools through MCP tool dispatch into the daemon provider.
func TestMCPEAB_DispatchRefusesAnotherTenant(t *testing.T) {
	p, credA, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
	ctx := mcpCallerContext("tenant-a")

	for _, tool := range []string{"platform_eab_get_credential_qr_code", "platform_eab_get_enrollment_url"} {
		res, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" tenant-b", err, codes.PermissionDenied)
		if res != nil {
			t.Fatalf("%s tenant-b returned %v", tool, res)
		}
		if _, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"credential_id": float64(credA.ID)}); err != nil {
			t.Fatalf("%s tenant-a: %v", tool, err)
		}
	}
}

// TestMCPEAB_ValidateRefusesAnotherTenant pins #2714: the validate tool
// applies the gRPC ValidateCredential tenant rule, so tenant-a, the system
// tenant and an operator holding tenant-b's KeyID and HMAC key get
// PermissionDenied and no record, while each is served its own tenant's.
func TestMCPEAB_ValidateRefusesAnotherTenant(t *testing.T) {
	const tool = "platform_eab_validate_credential"
	hmacKey := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03, 0x04})
	p, credA, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())

	credSystem := seedEABCredential(t, p.eabService.(*fakeEABService), "system", eab.StatusActive)

	callers := map[string]struct {
		ctx context.Context
		own *eab.Credential
	}{
		"tenant-a": {mcpCallerContext("tenant-a"), credA},
		"tenant-b": {mcpCallerContext("tenant-b"), credB},
		"system":   {mcpCallerContext("system"), credSystem},
		"operator": {operatorContext(), credSystem},
	}
	for name, caller := range callers {
		if caller.own != credB {
			res, err := registry.ExecuteTool(caller.ctx, tool,
				map[string]interface{}{"key_id": credB.KeyID, "hmac_key": hmacKey})
			requireEABCode(t, name+" validate tenant-b", err, codes.PermissionDenied)
			if res != nil {
				t.Fatalf("%s validate tenant-b returned %v", name, res)
			}
		}
		ctx, keyID := caller.ctx, caller.own.KeyID
		res, err := registry.ExecuteTool(ctx, tool, map[string]interface{}{"key_id": keyID, "hmac_key": hmacKey})
		if err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}
		if m, ok := res.(map[string]interface{}); !ok || m["valid"] != true {
			t.Fatalf("validate %s: got %v, want valid", name, res)
		}
	}

	// The invalid-key answer keeps its shape: valid=false, no error.
	res, err := registry.ExecuteTool(mcpCallerContext("tenant-a"), tool,
		map[string]interface{}{"key_id": "missing", "hmac_key": hmacKey})
	if err != nil {
		t.Fatalf("validate missing: %v", err)
	}
	if m, ok := res.(map[string]interface{}); !ok || m["valid"] != false {
		t.Fatalf("validate missing: got %v, want valid=false", res)
	}
}

// TestMCPEAB_SystemTenantAndOperatorReadOnlyTheirTenant: the system tenant
// and an unbound local caller with kernel peer credentials read the system
// tenant's credential and are refused tenant-b's; an unbound caller without
// peer credentials is refused.
func TestMCPEAB_SystemTenantAndOperatorReadOnlyTheirTenant(t *testing.T) {
	p, _, credB := newMCPEABTenantFixture(t)
	own := seedEABCredential(t, p.eabService.(*fakeEABService), "system", eab.StatusActive)
	for name, ctx := range map[string]context.Context{
		"system":   tokenCallerContext("system"),
		"operator": operatorContext(),
	} {
		for _, tc := range []struct {
			cred *eab.Credential
			want codes.Code
		}{{own, codes.OK}, {credB, codes.PermissionDenied}} {
			what := name + " on " + tc.cred.TenantID
			_, err := p.EABGetCredentialQRCode(ctx, tc.cred.ID, 0)
			requireEABCode(t, what+" qr", err, tc.want)
			_, err = p.EABGetEnrollmentURL(ctx, tc.cred.ID, "")
			requireEABCode(t, what+" url", err, tc.want)
			_, err = p.EABGetCredential(ctx, tc.cred.ID)
			requireEABCode(t, what+" get", err, tc.want)
			_, err = p.EABGetCredentialByKeyID(ctx, tc.cred.KeyID)
			requireEABCode(t, what+" get by key", err, tc.want)
		}
	}
	_, err := p.EABGetCredentialQRCode(context.Background(), credB.ID, 0)
	requireEABCode(t, "unbound qr", err, codes.PermissionDenied)
	_, err = p.EABGetEnrollmentURL(context.Background(), credB.ID, "")
	requireEABCode(t, "unbound url", err, codes.PermissionDenied)
}

// eabMCPVerbs is every MCP EAB tool, in the order of eabGRPCVerbs.
func eabMCPVerbs(t *testing.T, f eabSystemSide, cred *eab.Credential, tenant string) []eabVerbCall {
	t.Helper()
	registry := mcp.NewToolRegistry(f.mcp, logging.DefaultLogger())
	tool := func(name string, args map[string]interface{}) func(ctx context.Context) (interface{}, error) {
		return func(ctx context.Context) (interface{}, error) {
			return registry.ExecuteTool(ctx, "platform_eab_"+name, args)
		}
	}
	plain := func(call func(ctx context.Context) (interface{}, error)) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			_, err := call(ctx)
			return err
		}
	}
	list := func(args map[string]interface{}) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			res, err := tool("list_credentials", args)(ctx)
			if err != nil {
				return err
			}
			for _, c := range res.(map[string]interface{})["credentials"].([]map[string]interface{}) {
				err = errors.Join(err, errEABListedTenant(c["tenant_id"].(string), cred.TenantID))
			}
			return err
		}
	}
	byID := map[string]interface{}{"credential_id": float64(cred.ID)}
	validate := tool("validate_credential", map[string]interface{}{
		"key_id": cred.KeyID, "hmac_key": base64.RawURLEncoding.EncodeToString(cred.HMACKey),
	})
	return []eabVerbCall{
		{"create", func(ctx context.Context) error {
			_, err := f.mcp.EABCreateCredential(ctx, 1, tenant, 0, 0)
			return err
		}},
		{"list", list(map[string]interface{}{"tenant_id": tenant})},
		{"list by profile", list(map[string]interface{}{"tenant_id": tenant, "profile_id": float64(1)})},
		{"cleanup", plain(tool("cleanup_expired_credentials", map[string]interface{}{"tenant_id": tenant}))},
		{"get", plain(tool("get_credential", byID))},
		{"get by key id", plain(tool("get_credential_by_key_id", map[string]interface{}{"key_id": cred.KeyID}))},
		{"qr code", plain(tool("get_credential_qr_code", byID))},
		{"enrollment url", plain(tool("get_enrollment_url", byID))},
		{"validate", func(ctx context.Context) error {
			res, err := validate(ctx)
			if err == nil && res.(map[string]interface{})["valid"] != true {
				return errors.New("valid is not true")
			}
			return err
		}},
		{"revoke", plain(tool("revoke_credential", byID))},
		{"mark used", plain(tool("mark_credential_used", byID))},
		{"delete", plain(tool("delete_credential", byID))},
	}
}

// TestEAB_SystemSideOwnTenantOnly: every MCP EAB tool serves the system tenant
// and the local operator in the system tenant and refuses them another tenant;
// without a configured system tenant the operator is refused every tool.
func TestEAB_SystemSideOwnTenantOnly(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"system tenant": mcpCallerContext("system"),
		"operator":      operatorContext(),
	} {
		t.Run(name, func(t *testing.T) {
			requireEABAnotherTenantRefused(t, ctx, eabMCPVerbs)
			requireEABSystemTenantServed(t, ctx, eabMCPVerbs)
		})
	}
	t.Run("operator without a system tenant", func(t *testing.T) {
		for _, tenant := range []string{"", "system", "tenant-b"} {
			requireEABVerbsRefused(t, operatorContext(), eabMCPVerbs, "", tenant,
				func(f eabSystemSide) *eab.Credential { return f.other })
		}
	})
}

// mcpCallerContext is an MCP caller whose platform token is bound to
// tenantID, as the MCP transport binds it after AuthorizeToken.
func mcpCallerContext(tenantID string) context.Context {
	return mcp.ContextWithAuthorizedContext(context.Background(), &platformtoken.AuthorizedContext{TenantID: tenantID})
}

// mcpEABMutationTools are the per-credential MCP mutations (#2708).
var mcpEABMutationTools = []string{
	"platform_eab_revoke_credential",
	"platform_eab_delete_credential",
	"platform_eab_mark_credential_used",
}

// TestMCPEAB_MutationsRefuseAnotherTenant: a caller bound to tenant-a gets
// PermissionDenied when it revokes, deletes or marks used tenant-b's
// credential through MCP dispatch, and the credential is unchanged.
func TestMCPEAB_MutationsRefuseAnotherTenant(t *testing.T) {
	for _, tool := range mcpEABMutationTools {
		p, _, credB := newMCPEABTenantFixture(t)
		registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
		before := *credB

		_, err := registry.ExecuteTool(mcpCallerContext("tenant-a"), tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" tenant-a on tenant-b", err, codes.PermissionDenied)

		stored, err := p.eabService.Get(context.Background(), credB.ID)
		if err != nil {
			t.Fatalf("%s: tenant-b credential gone after refused call: %v", tool, err)
		}
		if stored.Status != before.Status || !stored.UsedAt.Equal(before.UsedAt) {
			t.Fatalf("%s: tenant-b credential changed: status %v used %v, want %v %v",
				tool, stored.Status, stored.UsedAt, before.Status, before.UsedAt)
		}
	}
}

// TestMCPEAB_MutationsAdmitOnlyTheOwner: a tenant, the system tenant and a
// local operator with peer credentials may revoke, delete and mark used a
// credential of the tenant each acts in; the system tenant and the operator
// are refused tenant-b's, which stays as it is.
func TestMCPEAB_MutationsAdmitOnlyTheOwner(t *testing.T) {
	callers := map[string]struct {
		ctx    context.Context
		tenant string
	}{
		"owner":    {mcpCallerContext("tenant-b"), "tenant-b"},
		"system":   {mcpCallerContext("system"), "system"},
		"operator": {operatorContext(), "system"},
	}
	for name, caller := range callers {
		for _, tool := range mcpEABMutationTools {
			p, _, credB := newMCPEABTenantFixture(t)
			registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
			own := credB
			if caller.tenant != credB.TenantID {
				own = seedEABCredential(t, p.eabService.(*fakeEABService), caller.tenant, eab.StatusActive)
				_, err := registry.ExecuteTool(caller.ctx, tool, map[string]interface{}{"credential_id": float64(credB.ID)})
				requireEABCode(t, name+" "+tool+" tenant-b", err, codes.PermissionDenied)
				requireEABUntouched(t, p.eabService.(*fakeEABService), credB.ID)
			}
			if _, err := registry.ExecuteTool(caller.ctx, tool, map[string]interface{}{"credential_id": float64(own.ID)}); err != nil {
				t.Fatalf("%s %s: %v", name, tool, err)
			}
			stored, err := p.eabService.Get(context.Background(), own.ID)
			switch tool {
			case "platform_eab_delete_credential":
				if err == nil {
					t.Fatalf("%s %s: credential still stored", name, tool)
				}
			case "platform_eab_revoke_credential":
				if err != nil || stored.Status != eab.StatusRevoked {
					t.Fatalf("%s %s: stored %v err %v, want revoked", name, tool, stored, err)
				}
			default:
				if err != nil || stored.Status != eab.StatusUsed {
					t.Fatalf("%s %s: stored %v err %v, want used", name, tool, stored, err)
				}
			}
		}
	}
}

// TestMCPEAB_UnboundCallerNoExistenceOracle: an unbound caller without peer
// credentials gets the same code for a known and an unknown credential from
// every per-credential tool, so the answer reveals nothing about the store.
func TestMCPEAB_UnboundCallerNoExistenceOracle(t *testing.T) {
	p, _, credB := newMCPEABTenantFixture(t)
	registry := mcp.NewToolRegistry(p, logging.DefaultLogger())
	const unknownID = float64(987654)
	tools := append([]string{
		"platform_eab_get_credential",
		"platform_eab_get_credential_qr_code",
		"platform_eab_get_enrollment_url",
	}, mcpEABMutationTools...)
	for _, tool := range tools {
		_, errKnown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"credential_id": float64(credB.ID)})
		requireEABCode(t, tool+" unbound known", errKnown, codes.PermissionDenied)
		_, errUnknown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"credential_id": unknownID})
		requireEABCode(t, tool+" unbound unknown", errUnknown, codes.PermissionDenied)
	}
	tool := "platform_eab_get_credential_by_key_id"
	_, errKnown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"key_id": credB.KeyID})
	requireEABCode(t, tool+" unbound known", errKnown, codes.PermissionDenied)
	_, errUnknown := registry.ExecuteTool(context.Background(), tool, map[string]interface{}{"key_id": "no-such-key"})
	requireEABCode(t, tool+" unbound unknown", errUnknown, codes.PermissionDenied)

	if _, err := p.eabService.Get(context.Background(), credB.ID); err != nil {
		t.Fatalf("credential gone after unbound calls: %v", err)
	}
}
