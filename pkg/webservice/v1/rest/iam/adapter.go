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

package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	qbiam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/pkg/tenantctx"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
)

// maxRuleMergeDepth bounds how deep ruleFieldResolver follows nested merge
// keys.
const maxRuleMergeDepth = 16

// maxRuleMergeWork bounds the work one policy document's rules may cost:
// the field copies and node visits of their merge keys, however often a
// mapping is referenced, and every node the decoder visits when it expands
// a rule's aliases and merge keys.
const maxRuleMergeWork = 100000

// ruleFieldResolver resolves rule mappings for one policy document. Each
// mapping is resolved once and its result reused (memo), a mapping met
// again while it is being resolved is a cycle, and every visit and field
// copy is charged against a work budget shared by the whole document.
type ruleFieldResolver struct {
	memo   map[*yaml.Node]map[string]*yaml.Node
	active map[*yaml.Node]bool
	work   int
}

func newRuleFieldResolver() *ruleFieldResolver {
	return &ruleFieldResolver{
		memo:   map[*yaml.Node]map[string]*yaml.Node{},
		active: map[*yaml.Node]bool{},
	}
}

func (r *ruleFieldResolver) charge(n int) error {
	r.work += n
	if r.work > maxRuleMergeWork {
		return errRuleMergeTooLarge{}
	}
	return nil
}

func (r *ruleFieldResolver) resolve(n *yaml.Node, depth int) (map[string]*yaml.Node, error) {
	if depth > maxRuleMergeDepth {
		return nil, errRuleMergeTooDeep{}
	}
	if err := r.charge(1); err != nil {
		return nil, err
	}
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, errRuleNotMapping{}
	}
	if fields, ok := r.memo[n]; ok {
		return fields, nil
	}
	if r.active[n] {
		return nil, errRuleMergeTooDeep{}
	}
	r.active[n] = true
	defer delete(r.active, n)
	explicit := make(map[string]*yaml.Node, len(n.Content)/2)
	merged := map[string]*yaml.Node{}
	for k := 0; k+1 < len(n.Content); k += 2 {
		key, val := n.Content[k], n.Content[k+1]
		// A key must be a plain scalar: an alias key's Value is its anchor
		// name, not the text the decoder reads, so the field checks and
		// the decoder could disagree about which field the rule sets.
		if key.Kind != yaml.ScalarNode {
			return nil, errRuleKeyNotScalar{}
		}
		if !isMergeKey(key) {
			explicit[key.Value] = val
			continue
		}
		for val != nil && val.Kind == yaml.AliasNode {
			val = val.Alias
		}
		sources := []*yaml.Node{val}
		if val != nil && val.Kind == yaml.SequenceNode {
			sources = val.Content
		}
		for _, src := range sources {
			fields, err := r.resolve(src, depth+1)
			if err != nil {
				return nil, err
			}
			if err := r.charge(len(fields)); err != nil {
				return nil, err
			}
			for name, v := range fields {
				if _, seen := merged[name]; !seen {
					merged[name] = v
				}
			}
		}
	}
	if err := r.charge(len(explicit)); err != nil {
		return nil, err
	}
	for name, v := range explicit {
		merged[name] = v
	}
	r.memo[n] = merged
	return merged, nil
}

// emptyScalar reports whether n (an alias followed) is a null or an empty
// scalar.
// isMergeKey reports whether key is a merge key as the yaml.v3 decoder
// reads one: the plain text "<<", untagged or tagged !!merge. A key tagged
// !!merge with any other text is an ordinary key to the decoder, so it must
// be one here too, or the field checks would see fields the rule does not
// set.
func isMergeKey(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && key.Value == "<<" &&
		(key.Tag == "" || key.Tag == "!" || key.ShortTag() == "!!merge")
}

// chargeExpansion charges one unit of work for every node the decoder
// visits when it decodes n: an alias is expanded at each use and a merged
// mapping is decoded again at each merge, so the walk follows aliases
// without memo, as the decoder does, and stops at the work limit.
func (r *ruleFieldResolver) chargeExpansion(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if err := r.charge(1); err != nil {
		return err
	}
	if n.Kind == yaml.AliasNode {
		return r.chargeExpansion(n.Alias)
	}
	for _, c := range n.Content {
		if err := r.chargeExpansion(c); err != nil {
			return err
		}
	}
	return nil
}

func emptyScalar(n *yaml.Node) bool {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n == nil {
		return true
	}
	return n.Kind == yaml.ScalarNode && (n.ShortTag() == "!!null" || strings.TrimSpace(n.Value) == "")
}

// sdkPolicySpecYAML is the spec_yaml the IAM SDK stores for a REST policy
// document. The pinned go-quicbaas decodes spec_yaml strictly as a
// PolicySpec (subjects, variables, rules), so a document that wraps it
// in a top-level `spec` mapping (with apiVersion, kind or metadata
// beside it) is sent as its `spec` mapping alone; a bare PolicySpec, an
// empty document or one without a `spec` mapping is sent unchanged,
// except that a rule effect in another case is sent lowercased.
func sdkPolicySpecYAML(specYAML string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(specYAML), &doc); err != nil {
		return nil, ErrInvalidPolicySpec{Reason: "spec_yaml is not a YAML policy document: " + err.Error()}
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return []byte(specYAML), nil
	}
	spec, wrapped := doc.Content[0], false
	if v := mappingValue(spec, "spec"); v != nil && v.Kind == yaml.MappingNode {
		spec, wrapped = v, true
	}
	// The SDK takes only lowercase effects; the rules' effects were
	// already checked (case-insensitively) by parsePolicyRulesFromYAML.
	changed := false
	if rules := mappingValue(spec, "rules"); rules != nil && rules.Kind == yaml.SequenceNode {
		for _, rule := range rules.Content {
			if rule.Kind != yaml.MappingNode {
				continue
			}
			effect := mappingValue(rule, "effect")
			if effect == nil || effect.Kind != yaml.ScalarNode {
				continue
			}
			if lower := strings.ToLower(effect.Value); lower != effect.Value && (lower == "allow" || lower == "deny") {
				effect.Value, changed = lower, true
			}
		}
	}
	if !wrapped && !changed {
		return []byte(specYAML), nil
	}
	out, err := yaml.Marshal(spec)
	if err != nil {
		return nil, ErrInvalidPolicySpec{Reason: "spec_yaml spec cannot be re-encoded: " + err.Error()}
	}
	return out, nil
}

// mappingValue is the value node of key in a YAML mapping node, or nil.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// parsePolicyRulesFromYAML extracts the rules slice from the canonical
// IAM Policy YAML document. Returns nil when the YAML cannot be parsed;
// callers should treat that as "no rules" and substitute a default.
func parsePolicyRulesFromYAML(specYAML string) ([]iamsdk.Rule, error) {
	if specYAML == "" {
		return nil, nil
	}
	type yamlRule struct {
		Name      string        `yaml:"name"`
		Effect    string        `yaml:"effect"`
		Priority  int           `yaml:"priority"`
		Actions   []string      `yaml:"actions"`
		Resources []string      `yaml:"resources"`
		Subjects  []interface{} `yaml:"subjects"`
		When      []interface{} `yaml:"when"`
		Unless    []interface{} `yaml:"unless"`
	}
	// Rules are decoded as nodes so each rule's keys can be checked:
	// yaml.Unmarshal drops unknown keys, and a misspelled subjects or
	// effect key would then broaden the rule. The document's metadata
	// (apiVersion, kind, metadata, other spec fields) stays free-form.
	knownRuleKeys := map[string]bool{
		"name": true, "effect": true, "priority": true, "actions": true,
		"resources": true, "subjects": true, "when": true, "unless": true,
	}
	var doc struct {
		Spec struct {
			Rules []yaml.Node `yaml:"rules"`
		} `yaml:"spec"`
		Rules []yaml.Node `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(specYAML), &doc); err != nil {
		return nil, ErrInvalidPolicySpec{Reason: "spec_yaml is not a YAML policy document: " + err.Error()}
	}
	nodes := doc.Spec.Rules
	if len(nodes) == 0 {
		nodes = doc.Rules
	}
	if len(nodes) == 0 {
		return nil, nil
	}
	src := make([]yamlRule, 0, len(nodes))
	resolver := newRuleFieldResolver()
	for i := range nodes {
		n := &nodes[i]
		// Aliases and merge keys are resolved first, so the checks below
		// see the rule's effective fields, as the decoder does.
		fields, err := resolver.resolve(n, 0)
		if err != nil {
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf("rule %d %s", i+1, err.Error())}
		}
		for key := range fields {
			if !knownRuleKeys[key] {
				return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf(
					"rule %d has unknown field %q; a rule takes name, effect, priority, actions and resources", i+1, key)}
			}
		}
		// An effect key that is present but null or empty is refused: it
		// decodes to the same empty string as an omitted key, and must not
		// take the omitted key's allow default.
		if ev, ok := fields["effect"]; ok && emptyScalar(ev) {
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf(
				"rule %d has an empty effect; the effect must be allow or deny", i+1)}
		}
		// The decoder expands the rule's aliases and merge keys afresh;
		// that expansion is charged to the document's work limit first.
		if err := resolver.chargeExpansion(n); err != nil {
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf("rule %d %s", i+1, err.Error())}
		}
		var r yamlRule
		if err := n.Decode(&r); err != nil {
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf("rule %d: %v", i+1, err)}
		}
		src = append(src, r)
	}
	out := make([]iamsdk.Rule, 0, len(src))
	for _, r := range src {
		// The SDK's flat Rules slice has no form for the YAML's when/unless
		// clauses or subject matchers: dropping them would turn a
		// conditional rule into an unconditional one, so refuse it.
		if len(r.When) > 0 || len(r.Unless) > 0 || len(r.Subjects) > 0 {
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf(
				"rule %q has when, unless or subjects clauses the REST policy API cannot carry to IAM", r.Name)}
		}
		// Only allow or deny (any case) is a rule effect: reading any
		// other value, a typo included, as allow would grant access the
		// author meant to refuse. A rule that names no effect keeps the
		// documented allow default.
		var effect iamsdk.Effect
		switch strings.ToLower(r.Effect) {
		case "", "allow":
			effect = iamsdk.EffectAllow
		case "deny":
			effect = iamsdk.EffectDeny
		default:
			return nil, ErrInvalidPolicySpec{Reason: fmt.Sprintf(
				"rule %q has effect %q; the effect must be allow or deny", r.Name, r.Effect)}
		}
		actions := make([]iamsdk.ActionMatcher, 0, len(r.Actions))
		for _, a := range r.Actions {
			actions = append(actions, iamsdk.ActionMatcher{Pattern: a})
		}
		resources := make([]iamsdk.ResourceMatcher, 0, len(r.Resources))
		for _, res := range r.Resources {
			resources = append(resources, iamsdk.ResourceMatcher{Pattern: res})
		}
		out = append(out, iamsdk.Rule{
			Name:      r.Name,
			Effect:    effect,
			Priority:  r.Priority,
			Actions:   actions,
			Resources: resources,
		})
	}
	return out, nil
}

// QuicBaaSIAMAdapter wraps a quicbaassdk.IAMClient to satisfy the
// IAMClient interface consumed by the REST handlers. The QuicBaaS SDK
// exposes IAM operations through nested per-resource clients
// (.User(), .Role(), …); this adapter flattens those into the wide
// interface the REST handlers expect.
//
// Tenant, Policy and Application requests are translated between the
// REST layer's local DTOs and the QuicBaaS SDK message types. User,
// Group and Role types are re-exported by the iamsdk package the REST
// router already imports, so those calls pass through as plain
// delegation.
type QuicBaaSIAMAdapter struct {
	client iamsdk.Client
	// refused holds the operations the backend has refused with a typed
	// unknown-method or Unimplemented answer (noteUnsupported); no other
	// answer is cached.
	refused sync.Map
	// transport is what the adapter knows of its client's transport for
	// the backend-dependent operations: stated by the daemon
	// (iamtransport.State) or read once from the SDK client at construction.
	transport transportSupport
}

// NewQuicBaaSIAMAdapter wraps the supplied SDK client. Callers should
// pass quicbaassdk.IAMClient (which is a type alias for iamsdk.Client).
func NewQuicBaaSIAMAdapter(client quicbaassdk.IAMClient) *QuicBaaSIAMAdapter {
	a := &QuicBaaSIAMAdapter{client: client, transport: detectTransport(client)}
	if stated, ok := client.(iamtransport.Client); ok {
		a.client = stated.IAMClient
	}
	return a
}

// -----------------------------------------------------------------------------
// User operations — direct delegation, types are shared between REST and SDK.
// -----------------------------------------------------------------------------

// CreateUser delegates to iamsdk.UserClient.Create, first resolving the
// request's role references, which may name roles, to the role IDs the SDK
// takes (ResolveRoleIDs). The caller's request is not modified.
func (a *QuicBaaSIAMAdapter) CreateUser(ctx context.Context, tenantID string, req *iamsdk.CreateUserRequest) (*iamsdk.User, error) {
	if req == nil {
		return nil, ErrInvalidRequestBody{Reason: "create user request is required"}
	}
	roleIDs, err := ResolveRoleIDs(ctx, a.client.Role(), tenantID, req.Roles)
	if err != nil {
		return nil, err
	}
	resolved := *req
	resolved.Roles = roleIDs
	return a.client.User().Create(ctx, tenantID, &resolved)
}

// GetUser delegates to iamsdk.UserClient.Get.
func (a *QuicBaaSIAMAdapter) GetUser(ctx context.Context, tenantID, userID string) (*iamsdk.User, error) {
	return a.client.User().Get(ctx, tenantID, userID)
}

// scanUsers reads the tenant's users page by page and returns the first one
// match accepts. It answers an SDK not-found error only when the listing is
// provably complete: the last page holds fewer than emailLookupPageSize users.
// A full page with no next-page token may hide later users (the v0.12.0-alpha
// embedded user list ignores PageToken), so that miss fails closed with an SDK
// unavailable error naming the truncated listing. Any List error is returned.
// op names the lookup in the errors; what names the key ("the email x").
func scanUsers(ctx context.Context, users iamsdk.UserClient, tenantID, op, what string, match func(*iamsdk.User) bool) (*iamsdk.User, error) {
	tok := ""
	seen := map[string]bool{}
	for {
		resp, err := users.List(ctx, tenantID, &iamsdk.ListUsersRequest{PageSize: emailLookupPageSize, PageToken: tok})
		if err != nil {
			return nil, err
		}
		if resp == nil {
			break
		}
		for i := range resp.Users {
			if match(&resp.Users[i]) {
				found := resp.Users[i]
				return &found, nil
			}
		}
		next := resp.Pagination.NextPageToken
		if next != "" && seen[next] {
			// A listing that hands back a token it already served ignores
			// PageToken: it would re-read the same page for ever.
			return nil, sdkerrors.NewUnavailable(op,
				"the user listing of tenant "+tenantID+" repeated the page token "+next+"; cannot tell whether a user has "+what)
		}
		seen[next] = true
		tok = next
		if tok == "" {
			if len(resp.Users) >= emailLookupPageSize {
				return nil, sdkerrors.NewUnavailable(op,
					"the user listing of tenant "+tenantID+" was truncated at a full page with no next-page token; cannot tell whether a user has "+what)
			}
			break
		}
	}
	return nil, sdkerrors.NewNotFound(op, "no user in tenant "+tenantID+" has "+what)
}

// emailLookupPageSize is the page size GetUserByEmail lists users with when
// it falls back to reading the tenant's users.
const emailLookupPageSize = 100

// GetUserByEmail delegates to iamsdk.UserClient.GetByEmail. The embedded
// transport of go-quicbaas v0.12.0-alpha routes no IAM.User/GetByEmail, so
// login's workspace-role lookup (WorkspaceRoleResolver) would fail there;
// only on that unknown-method error does GetUserByEmail read the tenant's
// users instead (scanUsers) and return the first user whose canonical email
// (canonicalEmail: trimmed and lower-cased) equals the canonical form of email,
// as the upstream lookup matches. Every other GetByEmail error is returned.
func (a *QuicBaaSIAMAdapter) GetUserByEmail(ctx context.Context, tenantID, email string) (*iamsdk.User, error) {
	users := a.client.User()
	user, err := users.GetByEmail(ctx, tenantID, email)
	if err == nil || !isUnknownMethod(err) {
		return user, err
	}
	want := canonicalEmail(email)
	return scanUsers(ctx, users, tenantID, "iam.GetUserByEmail", "the email "+email,
		func(u *iamsdk.User) bool { return canonicalEmail(u.Email) == want })
}

// canonicalEmail returns the form in which go-quicbaas compares emails: the
// pinned IdentityStore.GetUserByEmail trims and lower-cases the lookup key, and
// QRDBUserStorage stores and looks up NormalizeEmail's output, the same
// transformation. The GetUserByEmail list fallback compares both sides in this
// form so it finds the same account the upstream lookup would.
func canonicalEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// isUnknownMethod reports whether err says the transport does not route the
// method called.
func isUnknownMethod(err error) bool {
	var unknown *embedded.UnknownMethodError
	return errors.As(err, &unknown) || sdkerrors.IsUnimplemented(err)
}

// ListUsers delegates to iamsdk.UserClient.List.
func (a *QuicBaaSIAMAdapter) ListUsers(ctx context.Context, tenantID string, req *iamsdk.ListUsersRequest) (*iamsdk.ListUsersResponse, error) {
	return a.client.User().List(ctx, tenantID, req)
}

// UpdateUser delegates to iamsdk.UserClient.Update.
func (a *QuicBaaSIAMAdapter) UpdateUser(ctx context.Context, tenantID, userID string, req *iamsdk.UpdateUserRequest) (*iamsdk.User, error) {
	return a.client.User().Update(ctx, tenantID, userID, req)
}

// DeleteUser delegates to iamsdk.UserClient.Delete.
func (a *QuicBaaSIAMAdapter) DeleteUser(ctx context.Context, tenantID, userID string) error {
	return a.client.User().Delete(ctx, tenantID, userID)
}

// SetUserRoles replaces the user's roles with the referenced ones
// (SetUserRoles); no references leaves them alone.
func (a *QuicBaaSIAMAdapter) SetUserRoles(ctx context.Context, tenantID, userID string, roles []string) error {
	return SetUserRoles(ctx, a.client, tenantID, userID, roles)
}

// AssignRole delegates to iamsdk.UserClient.AssignRole, first resolving the
// role reference, which may name the role, to its ID (ResolveRoleID).
func (a *QuicBaaSIAMAdapter) AssignRole(ctx context.Context, tenantID, userID, roleRef string) error {
	roleID, err := ResolveRoleID(ctx, a.client.Role(), tenantID, roleRef)
	if err != nil {
		return err
	}
	return a.client.User().AssignRole(ctx, tenantID, userID, roleID)
}

// RevokeRole delegates to iamsdk.UserClient.RevokeRole, first resolving the
// role reference, which may name the role, to its ID (ResolveRoleID).
func (a *QuicBaaSIAMAdapter) RevokeRole(ctx context.Context, tenantID, userID, roleRef string) error {
	roleID, err := ResolveRoleID(ctx, a.client.Role(), tenantID, roleRef)
	if err != nil {
		return err
	}
	return a.client.User().RevokeRole(ctx, tenantID, userID, roleID)
}

// -----------------------------------------------------------------------------
// Group operations: the go-quicbaas v0.16.2 IAM SDK has no groups, so every
// call answers ErrGroupsNotSupported (an SDK unimplemented error).
// -----------------------------------------------------------------------------

func (a *QuicBaaSIAMAdapter) CreateGroup(ctx context.Context, tenantID string, req *groupCreateSpec) (*iamGroup, error) {
	return nil, groupsNotSupported("CreateGroup")
}

func (a *QuicBaaSIAMAdapter) GetGroup(ctx context.Context, tenantID, groupID string) (*iamGroup, error) {
	return nil, groupsNotSupported("GetGroup")
}

func (a *QuicBaaSIAMAdapter) ListGroups(ctx context.Context, tenantID string, req *listGroupsRequest) (*listGroupsResponse, error) {
	return nil, groupsNotSupported("ListGroups")
}

func (a *QuicBaaSIAMAdapter) UpdateGroup(ctx context.Context, tenantID, groupID string, req *groupUpdateSpec) (*iamGroup, error) {
	return nil, groupsNotSupported("UpdateGroup")
}

func (a *QuicBaaSIAMAdapter) DeleteGroup(ctx context.Context, tenantID, groupID string) error {
	return groupsNotSupported("DeleteGroup")
}

func (a *QuicBaaSIAMAdapter) AddGroupMember(ctx context.Context, tenantID, groupID, userID string) error {
	return groupsNotSupported("AddGroupMember")
}

func (a *QuicBaaSIAMAdapter) RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string) error {
	return groupsNotSupported("RemoveGroupMember")
}

// ListGroupMembers answers ErrGroupsNotSupported.
func (a *QuicBaaSIAMAdapter) ListGroupMembers(ctx context.Context, tenantID, groupID string) (*listMembersResponse, error) {
	return nil, groupsNotSupported("ListGroupMembers")
}

// -----------------------------------------------------------------------------
// Role operations.
// -----------------------------------------------------------------------------

func (a *QuicBaaSIAMAdapter) CreateRole(ctx context.Context, tenantID string, req *iamsdk.CreateRoleRequest) (*iamsdk.Role, error) {
	return a.client.Role().Create(ctx, tenantID, req)
}

func (a *QuicBaaSIAMAdapter) GetRole(ctx context.Context, tenantID, roleID string) (*iamsdk.Role, error) {
	return a.client.Role().Get(ctx, tenantID, roleID)
}

func (a *QuicBaaSIAMAdapter) ListRoles(ctx context.Context, tenantID string, req *iamsdk.ListRolesRequest) (*iamsdk.ListRolesResponse, error) {
	return a.client.Role().List(ctx, tenantID, req)
}

func (a *QuicBaaSIAMAdapter) UpdateRole(ctx context.Context, tenantID, roleID string, req *iamsdk.UpdateRoleRequest) (*iamsdk.Role, error) {
	return a.client.Role().Update(ctx, tenantID, roleID, req)
}

func (a *QuicBaaSIAMAdapter) DeleteRole(ctx context.Context, tenantID, roleID string) error {
	return a.client.Role().Delete(ctx, tenantID, roleID)
}

// -----------------------------------------------------------------------------
// Tenant operations — translate between local REST DTOs and SDK types.
// -----------------------------------------------------------------------------

func (a *QuicBaaSIAMAdapter) CreateTenant(ctx context.Context, req *CreateTenantRequest) (*TenantResponse, error) {
	if req == nil {
		return nil, errors.New("create tenant request is required")
	}
	sdkReq := &iamsdk.CreateTenantRequest{
		ID:   req.ID,
		Name: req.Name,
	}
	if req.Settings != nil {
		sdkReq.Settings = encodeTenantSettings(req.Settings)
	}
	t, err := a.client.Tenant().Create(ctx, sdkReq)
	if err != nil {
		return nil, err
	}
	return decodeTenant(t), nil
}

func (a *QuicBaaSIAMAdapter) GetTenant(ctx context.Context, tenantID string) (*TenantResponse, error) {
	t, err := a.client.Tenant().Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return decodeTenant(t), nil
}

// ListTenants answers one window of the tenants, ordered by ID, with the
// real total. The pinned SDK's tenant list takes only a page size (no offset,
// no total), so the adapter reads every tenant (PageSize 0) and pages
// locally; a limit <= 0 returns every tenant from the offset.
func (a *QuicBaaSIAMAdapter) ListTenants(ctx context.Context, limit, offset int32) (*ListTenantsResponse, error) {
	resp, err := a.client.Tenant().List(ctx, &iamsdk.ListTenantsRequest{})
	if err != nil {
		return nil, err
	}
	all := resp.Tenants
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })

	start := int(offset)
	if start < 0 {
		start = 0
	}
	if start > len(all) {
		start = len(all)
	}
	end := len(all)
	if limit > 0 && start+int(limit) < end {
		end = start + int(limit)
	}

	out := &ListTenantsResponse{
		PaginatedResponse: PaginatedResponse{Total: int64(len(all)), Limit: limit, Offset: offset},
		Tenants:           make([]TenantResponse, 0, end-start),
	}
	for i := start; i < end; i++ {
		out.Tenants = append(out.Tenants, *decodeTenant(&all[i]))
	}
	return out, nil
}

func (a *QuicBaaSIAMAdapter) UpdateTenant(ctx context.Context, tenantID string, req *UpdateTenantRequest) (*TenantResponse, error) {
	if req == nil {
		return nil, errors.New("update tenant request is required")
	}
	// The SDK's tenant update stores DisplayName as the tenant name.
	sdkReq := &iamsdk.UpdateTenantRequest{DisplayName: req.Name}
	if req.Settings != nil {
		sdkReq.Settings = encodeTenantSettings(req.Settings)
	}
	t, err := a.client.Tenant().Update(ctx, tenantID, sdkReq)
	if err != nil {
		return nil, err
	}
	return decodeTenant(t), nil
}

func (a *QuicBaaSIAMAdapter) DeleteTenant(ctx context.Context, tenantID string) error {
	return a.client.Tenant().Delete(ctx, tenantID)
}

// -----------------------------------------------------------------------------
// Policy operations — translate between local REST DTOs and SDK types.
// -----------------------------------------------------------------------------

func (a *QuicBaaSIAMAdapter) CreatePolicy(ctx context.Context, tenantID string, req *CreatePolicyRequest) (*PolicyResponse, error) {
	if req == nil {
		return nil, errors.New("create policy request is required")
	}
	sdkReq := &iamsdk.CreatePolicyRequest{
		Name:        req.Name,
		Description: req.Description,
		Enabled:     true,
		Priority:    int(req.Priority),
		SpecYAML:    []byte(req.SpecYAML),
		Labels:      req.Labels,
	}
	// The IAM SDK validates `req.Rules` length at create time even when
	// SpecYAML carries the canonical document. The REST contract only
	// surfaces SpecYAML; parse the YAML's `spec.rules` into the SDK's
	// flat Rules slice so validation passes. YAML that cannot be parsed is
	// an error; YAML that carries no rules (or no YAML at all) gets a
	// minimal deny-all placeholder rule, so callers supplying just a
	// name + description still succeed.
	rules, err := parsePolicyRulesFromYAML(req.SpecYAML)
	if err != nil {
		return nil, err
	}
	if sdkReq.SpecYAML, err = sdkPolicySpecYAML(req.SpecYAML); err != nil {
		return nil, err
	}
	if policyYAMLNamesGroup(sdkReq.SpecYAML) {
		return nil, groupsNotSupported("CreatePolicy")
	}
	if len(rules) > 0 {
		sdkReq.Rules = rules
	} else {
		sdkReq.Rules = []iamsdk.Rule{{
			Name:    "default",
			Effect:  iamsdk.EffectDeny,
			Actions: []iamsdk.ActionMatcher{{Pattern: "*"}},
		}}
	}
	p, err := a.client.Policy().Create(iamTenantContext(ctx, tenantID), tenantID, sdkReq)
	if err != nil {
		return nil, err
	}
	return decodePolicy(tenantID, p), nil
}

func (a *QuicBaaSIAMAdapter) GetPolicy(ctx context.Context, tenantID, policyName string) (*PolicyResponse, error) {
	p, err := a.client.Policy().Get(iamTenantContext(ctx, tenantID), tenantID, policyName)
	if err != nil {
		return nil, err
	}
	return decodePolicy(tenantID, p), nil
}

// ListPolicies answers one window of the tenant's policies, ordered by name,
// with the real total. The pinned SDK's policy list pages by cursor (no
// offset) and its order is not stable, so the adapter reads every page and
// cuts the window locally: consecutive offsets never repeat or skip a policy.
// A limit <= 0 returns every policy from the offset.

func (a *QuicBaaSIAMAdapter) ListPolicies(ctx context.Context, tenantID string, limit, offset int32) (*ListPoliciesResponse, error) {
	var all []iamsdk.Policy
	seen := map[string]bool{}
	sdkReq := &iamsdk.ListPoliciesRequest{}
	for {
		resp, err := a.client.Policy().List(iamTenantContext(ctx, tenantID), tenantID, sdkReq)
		if err != nil {
			return nil, err
		}
		all = append(all, resp.Policies...)
		if !resp.HasMore {
			break
		}
		// A page that claims more without a fresh cursor would loop forever
		// or cut the list short: refuse it rather than answer a partial page.
		if resp.NextCursor == "" || seen[resp.NextCursor] {
			return nil, fmt.Errorf("list policies of tenant %q: upstream reported more policies without a new cursor", tenantID)
		}
		seen[resp.NextCursor] = true
		sdkReq = &iamsdk.ListPoliciesRequest{Cursor: resp.NextCursor}
	}
	slices.SortStableFunc(all, func(x, y iamsdk.Policy) int {
		return strings.Compare(x.Name, y.Name)
	})
	start := min(max(int(offset), 0), len(all))
	end := len(all)
	if limit > 0 && start+int(limit) < end {
		end = start + int(limit)
	}
	page := all[start:end]
	out := &ListPoliciesResponse{
		PaginatedResponse: PaginatedResponse{Total: int64(len(all)), Limit: limit, Offset: offset},
		Policies:          make([]PolicyResponse, 0, len(page)),
	}
	for i := range page {
		out.Policies = append(out.Policies, *decodePolicy(tenantID, &page[i]))
	}
	return out, nil
}

func (a *QuicBaaSIAMAdapter) UpdatePolicy(ctx context.Context, tenantID, policyName string, req *UpdatePolicyRequest) (*PolicyResponse, error) {
	if req == nil {
		return nil, errors.New("update policy request is required")
	}
	// SDK does not accept raw SpecYAML on update — to reapply YAML we must
	// delete and re-create the policy. Surface the limitation as an error so
	// callers fall through to the create+delete path or use the partial
	// pointer-field updates the SDK does support.
	if req.SpecYAML != "" {
		if spec, err := sdkPolicySpecYAML(req.SpecYAML); err == nil && policyYAMLNamesGroup(spec) {
			return nil, groupsNotSupported("UpdatePolicy")
		}
		return nil, errors.New("update via spec_yaml not supported by IAM SDK; delete and re-create instead")
	}
	// Only the fields the request names are sent: a field it leaves out
	// keeps its stored value, whoever changed it last.
	sdkReq := &iamsdk.UpdatePolicyRequest{Labels: req.Labels}
	if req.updatesDescription() {
		desc := req.Description
		sdkReq.Description = &desc
	}
	if req.updatesPriority() {
		prio := int(req.Priority)
		sdkReq.Priority = &prio
	}
	p, err := a.client.Policy().Update(iamTenantContext(ctx, tenantID), tenantID, policyName, sdkReq)
	if err != nil {
		a.noteUnsupported(opUpdatePolicy, err)
		// The pinned embedded transport does not dispatch policy update:
		// refuse it as 501, never 500. Only a refusal of the verb by its
		// code or type maps to 501 (verbRefused): an SDK Unavailable that
		// wraps an Unimplemented status stays the outage it is, and the
		// error text is never matched, so a not-found naming a policy
		// "unimplemented" keeps its 404.
		if verbRefused(err) {
			return nil, status.Errorf(codes.Unimplemented, "policy update is not implemented by the pinned IAM service: %v", err)
		}
		return nil, err
	}
	return decodePolicy(tenantID, p), nil
}

func (a *QuicBaaSIAMAdapter) DeletePolicy(ctx context.Context, tenantID, policyName string) error {
	return a.client.Policy().Delete(iamTenantContext(ctx, tenantID), tenantID, policyName)
}

func (a *QuicBaaSIAMAdapter) ValidatePolicy(ctx context.Context, tenantID, specYAML string) (*ValidatePolicyResponse, error) {
	// IAM validates the original document: the flat CreatePolicy
	// conversion's representability checks stay on creation, so a policy
	// IAM accepts (role-scoped subjects, conditions) gets IAM's verdict
	// here, as it does over gRPC.
	policy := &iamsdk.Policy{
		TenantID: tenantID,
		SpecYAML: []byte(specYAML),
	}
	resp, err := a.client.Policy().Validate(iamTenantContext(ctx, tenantID), tenantID, policy)
	if err != nil {
		a.noteUnsupported(opValidatePolicy, err)
		// The pinned embedded transport does not dispatch validation:
		// refuse it as 501, never 500 (typed errors only, as in update).
		if verbRefused(err) {
			return nil, status.Errorf(codes.Unimplemented, "policy validation is not implemented by the pinned IAM service: %v", err)
		}
		return nil, err
	}
	out := &ValidatePolicyResponse{Valid: resp.Valid}
	for _, e := range resp.Errors {
		out.Errors = append(out.Errors, e.Message)
	}
	return out, nil
}

func (a *QuicBaaSIAMAdapter) TestPolicy(ctx context.Context, tenantID string, req *TestPolicyRequest) (*TestPolicyResponse, error) {
	if req == nil {
		return nil, errors.New("test policy request is required")
	}
	// The QuicBaaS SDK runs test cases against a named policy. The REST
	// shape only describes a single inline check; wrap it as a one-element
	// test case so the underlying engine evaluates the same scenario.
	contextMap := make(map[string]interface{}, len(req.Context))
	for k, v := range req.Context {
		contextMap[k] = v
	}
	subject := iamsdk.Subject{
		ID:       req.SubjectID,
		TenantID: tenantID,
		Roles:    req.Roles,
		Groups:   req.Groups,
		// The same conversion CheckPermission uses, so a named test and a
		// live check decide an attribute-dependent policy alike.
		Attributes: toAnyMap(req.Attributes),
	}
	sdkReq := &iamsdk.TestPolicyRequest{
		PolicyName: req.PolicyName,
		TestCases: []iamsdk.TestCase{{
			Name:     "rest-inline",
			Subject:  subject,
			Action:   req.Action,
			Resource: req.Resource,
			Context:  contextMap,
		}},
	}
	resp, err := a.client.Policy().Test(iamTenantContext(ctx, tenantID), tenantID, sdkReq)
	if err != nil {
		a.noteUnsupported(opTestPolicy, err)
		return nil, err
	}
	return testPolicyResponseFromSDK(resp)
}

// testPolicyResponseFromSDK maps the inline case's result to the REST shape.
// Allowed is the actual authorization decision: the SDK's Passed only says
// whether the case met its expected result, so a passing deny case is denied.
func testPolicyResponseFromSDK(resp *iamsdk.TestPolicyResponse) (*TestPolicyResponse, error) {
	// A test answers with a decision for the submitted case or not at all:
	// no result, an evaluation error or an effect outside allow/deny is an
	// error. The SDK's Effect is an int whose zero value is EffectDeny, so a
	// result that omits its effect reads as deny; it cannot be told apart
	// here.
	if resp == nil || len(resp.Results) == 0 {
		return nil, ErrPolicyTestNoDecision{Reason: "the IAM service returned no result for the test case"}
	}
	first := resp.Results[0]
	if first.Error != "" {
		return nil, ErrPolicyTestNoDecision{Reason: "evaluation failed: " + first.Error}
	}
	switch first.ActualResult {
	case iamsdk.EffectAllow, iamsdk.EffectDeny:
	default:
		return nil, ErrPolicyTestNoDecision{Reason: fmt.Sprintf("unrecognised effect %q", first.ActualResult)}
	}
	return &TestPolicyResponse{
		MatchedRule:      first.MatchedRule,
		Allowed:          first.ActualResult == iamsdk.EffectAllow,
		EvaluationTimeNs: first.EvaluationTimeNs,
	}, nil
}

// -----------------------------------------------------------------------------
// Application operations.
// -----------------------------------------------------------------------------

// iamTenantContext binds tenantID as the tenant an app or policy call acts
// for. go-quicbaas v0.16.2 refuses a system-bound caller naming another
// tenant on the IAM app routes (tenantctx.Target), and the embedded transport
// binds the system tenant when the context carries none. Its policy routes
// store and evaluate a policy for the bound tenant: unbound, a created policy
// never reaches the tenant's decisions and a test is decided without it. The REST route has
// already confined tenantID to the caller (RequireOwnTenant or the verified
// session), so the call is bound to it. A context already bound to another
// non-system tenant is left as it is, so the SDK still refuses it.
func iamTenantContext(ctx context.Context, tenantID string) context.Context {
	if bound, ok := tenantctx.Lookup(ctx); ok && bound != tenantID && !tenantctx.IsSystem(bound) {
		return ctx
	}
	return tenantctx.WithTenant(ctx, tenantID)
}

// RegisterApp registers the app upstream for tenantID and answers it with
// the requested resource prefix stored and its one-time client secret.
func (a *QuicBaaSIAMAdapter) RegisterApp(ctx context.Context, tenantID string, req *iamsdk.RegisterAppRequest) (*iamsdk.Application, error) {
	bound := iamTenantContext(ctx, tenantID)
	app, err := a.client.App().Register(bound, tenantID, req)
	if err != nil || app == nil || req == nil {
		return app, err
	}
	// The embedded go-quicbaas v0.16.2 register stores no resource prefix
	// and answers no client secret (UPSTREAM go-quicbaas: handleIAMAppRegister
	// passes ResourcePrefix "" and sdkAppFromInternal copies no secret). The
	// registration is completed with the SDK's own verbs: the requested prefix
	// is stored by Update and the one-time secret is issued by RotateSecret,
	// so the client can authenticate with the secret it is answered. Either
	// step runs only when the backend left it undone; a failed step deletes
	// the half-registered application so the caller can register again.
	if req.ResourcePrefix != "" && app.ResourcePrefix != req.ResourcePrefix {
		updated, err := a.client.App().Update(bound, tenantID, app.ClientID, &iamsdk.UpdateAppRequest{ResourcePrefix: req.ResourcePrefix})
		if err != nil {
			return nil, a.abandonRegisteredApp(bound, tenantID, app.ClientID, "store the resource prefix", err)
		}
		if updated != nil {
			app = updated
		} else {
			app.ResourcePrefix = req.ResourcePrefix
		}
	}
	if app.ClientSecret == "" {
		rotated, err := a.client.App().RotateSecret(bound, tenantID, app.ClientID)
		if err == nil && (rotated == nil || rotated.ClientSecret == "") {
			err = errors.New("the backend issued no client secret")
		}
		if err != nil {
			return nil, a.abandonRegisteredApp(bound, tenantID, app.ClientID, "issue the client secret", err)
		}
		app.ClientSecret = rotated.ClientSecret
	}
	return app, nil
}

// abandonRegisteredApp deletes an application whose registration could not
// be completed and answers the step's failure, joined with the delete's own
// failure when the application could not be removed.
func (a *QuicBaaSIAMAdapter) abandonRegisteredApp(ctx context.Context, tenantID, clientID, step string, cause error) error {
	err := fmt.Errorf("register app: %s: %w", step, cause)
	if delErr := a.client.App().Delete(ctx, tenantID, clientID); delErr != nil {
		return errors.Join(err, fmt.Errorf("register app: delete the incomplete application %s: %w", clientID, delErr))
	}
	return err
}

// GetApp answers the tenant's application clientID (docs/plans/3336.md).
// The tenant's list is read to its end (readTenantApps) and decides ownership
// (rules 1 and 2): a failed list answers the list's own failure (rows 3 to
// 6); an ID the list does not hold answers errAppLookupIncomplete when the
// list is not complete (row 7), and otherwise ErrAppNotFound (rows 1 and 2),
// except an ID that itself names this tenant, which getUnlistedApp reads
// (row 13). Get runs for no other unlisted ID, so a foreign and an absent ID
// answer alike and no lookup touches another tenant's records. An
// application whose record names another tenant, or none at all, is still
// ErrAppNotFound (row 2's second guard). A held ID whose Get answers a miss
// is decided by appMissError (row 8).
func (a *QuicBaaSIAMAdapter) GetApp(ctx context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	listing, err := a.readTenantApps(ctx, tenantID, clientID)
	if err != nil {
		return nil, err
	}
	if !listing.held {
		// No Get runs for an ID the tenant's list does not hold, so a
		// foreign ID is never looked up in another tenant's records and
		// answers exactly as an absent one (rules 1 and 2).
		if !listing.complete {
			return nil, errAppLookupIncomplete{}
		}
		return a.getUnlistedApp(ctx, tenantID, clientID)
	}
	app, err := a.client.App().Get(iamTenantContext(ctx, tenantID), tenantID, clientID)
	if err != nil {
		if missErr := a.appMissError(ctx, tenantID, clientID, err); missErr != nil {
			return nil, missErr
		}
		return nil, err
	}
	if app == nil || app.TenantID != tenantID {
		return nil, ErrAppNotFound{TenantID: tenantID, AppID: clientID}
	}
	return app, nil
}

// getUnlistedApp answers an ID the tenant's complete list does not hold
// (docs/plans/3336.md rows 1, 2 and 13). The pinned List skips a record it
// cannot read and counts only what it returned, so the omission alone does
// not prove the application absent (#3435). A client ID the backend mints
// names its tenant (app_<tenant>_<suffix>): one that names this tenant is
// read directly, and only a miss of the record itself is ErrAppNotFound. A
// record the read answers is served, a missing shard is
// errAppLookupIncomplete, and any other failure is the lookup's own. An ID
// that names another tenant, or none, is ErrAppNotFound with no Get: its
// owner is unknown, and a failed read must not tell it from an absent one.
func (a *QuicBaaSIAMAdapter) getUnlistedApp(ctx context.Context, tenantID, clientID string) (*iamsdk.Application, error) {
	miss := ErrAppNotFound{TenantID: tenantID, AppID: clientID}
	if tenantID == "" || qbiam.TenantFromClientID(clientID) != tenantID {
		return nil, miss
	}
	app, err := a.client.App().Get(iamTenantContext(ctx, tenantID), tenantID, clientID)
	if err != nil {
		if notFound, explicit := explicitNotFound(err); explicit {
			if notFound {
				return nil, miss
			}
			return nil, err
		}
		if storeMissIsDeletion(err) {
			return nil, miss
		}
		if isStoreRecordMiss(err) {
			return nil, errAppLookupIncomplete{}
		}
		return nil, err
	}
	if app == nil || app.TenantID != tenantID {
		return nil, miss
	}
	return app, nil
}

// readTenantApps reads the tenant's App().List once and reports what it
// says of clientID (docs/plans/3336.md rule 1 and row 7). The pinned List
// takes no cursor or offset, so two calls are two independent answers, not
// pages of one snapshot: IDs seen in an older answer never count toward a
// newer TotalCount (#3433). An ID the answer lists is held. The answer is
// complete only when the distinct applications it returns reach its
// TotalCount; a short answer (a backend that caps its response) is
// incomplete until the SDK supplies a continuation that ties pages
// together (row 7). A failed List answers the list's failure
// (getAppListError, rows 3 to 6); a nil answer is incomplete.
func (a *QuicBaaSIAMAdapter) readTenantApps(ctx context.Context, tenantID, clientID string) (tenantAppListing, error) {
	resp, err := a.client.App().List(iamTenantContext(ctx, tenantID), tenantID)
	if err != nil {
		return tenantAppListing{}, getAppListError(tenantID, err)
	}
	if resp == nil {
		return tenantAppListing{}, nil
	}
	if tenantListsApp(resp.Applications, tenantID, clientID) {
		return tenantAppListing{held: true, complete: true}, nil
	}
	read := make(map[string]bool, len(resp.Applications))
	for i := range resp.Applications {
		read[resp.Applications[i].ClientID] = true
	}
	return tenantAppListing{complete: len(read) >= resp.TotalCount}, nil
}

// tenantAppListing is what the tenant's list, read to its end, says of an
// ID: held, that the answer holds it as the tenant's; complete, that the
// answer returned at least as many applications as its TotalCount. A complete list
// that does not hold the ID is no proof that it is absent: the pinned List
// skips a record it cannot read and counts only what it returned, so
// getUnlistedApp decides it (#3435).
type tenantAppListing struct {
	held     bool
	complete bool
}

// tenantListsApp reports whether the tenant's list holds clientID as an
// application of the tenant (or one that names no tenant). A listed
// application another tenant owns is not this tenant's.
func tenantListsApp(apps []iamsdk.Application, tenantID, clientID string) bool {
	for i := range apps {
		listed := &apps[i]
		if listed.ClientID == clientID && (listed.TenantID == "" || listed.TenantID == tenantID) {
			return true
		}
	}
	return false
}

// appMissError answers the error a Get, Update, Delete or RotateSecret
// failure err on the tenant's held ID stands for when it is an application
// miss, and nil when it is none (docs/plans/3336.md row 8). An explicit
// NotFound code (the SDK's own, then a gRPC status) is a candidate miss that
// a second list read to its end decides (confirmAppMiss); any other
// explicit code is none. The embedded store's uncoded missing-record error
// is never a miss (confirmStoreMiss).
func (a *QuicBaaSIAMAdapter) appMissError(ctx context.Context, tenantID, clientID string, err error) error {
	if notFound, ok := explicitNotFound(err); ok {
		if !notFound {
			return nil
		}
		return a.confirmAppMiss(ctx, tenantID, clientID)
	}
	if isStoreRecordMiss(err) {
		return a.confirmStoreMiss(ctx, tenantID, clientID)
	}
	return nil
}

// confirmAppMiss reads the tenant's list a second time (docs/plans/3336.md
// row 8): an ID gone from a complete list, after the backend answered it a
// miss, answers ErrAppNotFound; one it still lists the fixed
// errAppLookupUnconfirmed (500); and a list not read to its end (row 7), or
// failed, the fixed errAppLookupIncomplete (503). None names a tenant or
// client ID.
func (a *QuicBaaSIAMAdapter) confirmAppMiss(ctx context.Context, tenantID, clientID string) error {
	listing, err := a.readTenantApps(ctx, tenantID, clientID)
	if err != nil || !listing.complete {
		return errAppLookupIncomplete{}
	}
	if listing.held {
		return errAppLookupUnconfirmed{}
	}
	return ErrAppNotFound{TenantID: tenantID, AppID: clientID}
}

// confirmStoreMiss answers the embedded store's uncoded missing-record
// error on the tenant's held ID (docs/plans/3336.md row 8, #3433). The store
// answers a missing shard with the same error as a deleted record, and the
// pinned List skips a record it cannot read and counts only what it
// returned, so a second list that omits the ID cannot tell a deletion from
// a storage fault: the miss is never a 404. A second list that still holds
// the ID answers the fixed errAppLookupUnconfirmed (500); any other answer,
// the fixed errAppLookupIncomplete (503). Neither names a tenant or client
// ID.
func (a *QuicBaaSIAMAdapter) confirmStoreMiss(ctx context.Context, tenantID, clientID string) error {
	listing, err := a.readTenantApps(ctx, tenantID, clientID)
	if err == nil && listing.held {
		return errAppLookupUnconfirmed{}
	}
	return errAppLookupIncomplete{}
}

// errAppLookupUnconfirmed answers an application miss a second list read to
// its end contradicts: the tenant still lists the ID. A server fault (500,
// docs/plans/3336.md row 8), which the handler maps by its type. Its text
// is fixed and names no tenant or client ID.
type errAppLookupUnconfirmed struct{}

func (errAppLookupUnconfirmed) Error() string {
	return "the backend could not confirm the application lookup"
}

// errAppLookupIncomplete answers an application lookup whose tenant list
// could not decide it (docs/plans/3336.md row 7): a page was nil or failed
// after the first, a page added nothing, or the total changed twice in a
// row before the pages read reached it. 503,
// mapped by its type, under a fixed text that names no tenant or client ID.
type errAppLookupIncomplete struct{}

func (errAppLookupIncomplete) Error() string {
	return "the backend could not confirm the application lookup"
}

// explicitNotFound reads the explicit code err carries, the SDK's own
// first, then a gRPC status: ok reports that err carries one, and notFound
// that it is NotFound. An explicit code always decides: a failure such as
// Unavailable is never read as a miss from its text (#3406). An SDK error
// is explicit whatever its code: CodeUnknown, too, decides over anything it
// wraps and over its text, so an SDK Unknown is never an application or
// tenant miss (#3336).
func explicitNotFound(err error) (notFound, ok bool) {
	var qb *sdkerrors.QBError
	if errors.As(err, &qb) {
		return qb.Code == sdkerrors.CodeNotFound, true
	}
	if st, isStatus := status.FromError(err); isStatus {
		return st.Code() == codes.NotFound, true
	}
	return false, false
}

// isStoreRecordMiss reports whether err carries the embedded IAM store's
// typed not-found answer: the pinned SDK's *DatabaseError with code
// ErrNotFound, as pkg/storage/quicbaas reads an entity miss. The embedded
// backend answers it as a bare store error, never inside an SDK error. Only
// the type and its code decide, never any "not_found" in a message. On an
// application lookup of a held ID it is a candidate miss that a second list
// decides (appMissError, docs/plans/3336.md row 8).
func isStoreRecordMiss(err error) bool {
	var dbErr *quicbaassdk.DatabaseError
	return errors.As(err, &dbErr) && dbErr.Code == quicbaassdk.ErrNotFound
}

// storeMissIsDeletion reports whether err is the embedded store's answer for
// a record it does not hold: its *DatabaseError with code ErrNotFound and no
// cause beneath it. The store answers a missing shard with the same code over
// the shard's error, which confirmStoreMiss reads as indeterminate: that is a
// storage fault, never proof of a deletion.
func storeMissIsDeletion(err error) bool {
	var dbErr *quicbaassdk.DatabaseError
	return errors.As(err, &dbErr) && dbErr != nil && dbErr.Code == quicbaassdk.ErrNotFound && dbErr.Err == nil
}

// errAppListRecordMissing replaces the embedded store's missing-record
// diagnostic on a list: a record the tenant's index names is gone, which is
// a server fault (500), never an absent resource. Its text names no tenant,
// and the handler maps the type before it reads any text (#3406).
type errAppListRecordMissing struct{}

func (errAppListRecordMissing) Error() string {
	return "list applications: an application record the tenant's index names is missing"
}

// listAppsError maps a failed list: List takes a tenant and no application,
// so an explicit NotFound is the unknown tenant (404, docs/iam/api.md §9);
// the embedded store's missing-record error, with no explicit code, is a
// missing index record (500). Any other failure passes through as it is.
func listAppsError(tenantID string, err error) error {
	if notFound, ok := explicitNotFound(err); ok {
		if notFound {
			return ErrTenantNotFound{TenantID: tenantID}
		}
		return err
	}
	if isStoreRecordMiss(err) {
		return errAppListRecordMissing{}
	}
	return err
}

// errAppListFailed carries the failure of the tenant's list an
// application route decides ownership from (docs/plans/3336.md rows 4 to
// 6): err is the list's failure as listAppsError maps it, and the handler
// writes it through the one function ListApps' failure goes through. It
// does not unwrap, so nothing reads err as the route's own failure.
type errAppListFailed struct{ err error }

func (errAppListFailed) Error() string {
	return "the tenant's application list failed"
}

// getAppListError maps the failed first page of the list GetApp decides
// ownership from: listAppsError's unknown tenant answers as it is (row 3),
// and any other failure is carried as errAppListFailed. None names the
// client ID.
func getAppListError(tenantID string, err error) error {
	mapped := listAppsError(tenantID, err)
	var tenantMiss ErrTenantNotFound
	if errors.As(mapped, &tenantMiss) {
		return mapped
	}
	return errAppListFailed{err: mapped}
}

func (a *QuicBaaSIAMAdapter) ListApps(ctx context.Context, tenantID string, limit, offset int32) (*ListAppsResponse, error) {
	resp, err := a.client.App().List(iamTenantContext(ctx, tenantID), tenantID)
	if err != nil {
		return nil, listAppsError(tenantID, err)
	}
	// The upstream List takes no paging, so the page is cut here.
	total := resp.TotalCount
	if n := len(resp.Applications); n > total {
		total = n
	}
	// The upstream order is not stable (a map range in the pinned storage):
	// sort a copy by the unique ClientID so pages never repeat or skip apps.
	apps := slices.Clone(resp.Applications)
	slices.SortStableFunc(apps, func(x, y iamsdk.Application) int {
		return strings.Compare(x.ClientID, y.ClientID)
	})
	start := min(max(int(offset), 0), len(apps))
	end := len(apps)
	if limit > 0 && start+int(limit) < end {
		end = start + int(limit)
	}
	page := apps[start:end]
	out := &ListAppsResponse{
		PaginatedResponse: PaginatedResponse{Total: int64(total)},
		Apps:              make([]AppResponse, 0, len(page)),
	}
	for i := range page {
		out.Apps = append(out.Apps, *decodeApp(tenantID, &page[i]))
	}
	return out, nil
}

func (a *QuicBaaSIAMAdapter) UpdateApp(ctx context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	if _, err := a.GetApp(ctx, tenantID, clientID); err != nil {
		return nil, err
	}
	app, err := a.client.App().Update(iamTenantContext(ctx, tenantID), tenantID, clientID, req)
	if err != nil {
		// An application deleted after the check above answers the same
		// miss as one that was never there.
		if missErr := a.appMissError(ctx, tenantID, clientID, err); missErr != nil {
			return nil, missErr
		}
		return nil, a.appOperationUnsupported(opUpdateApp, "app update", err)
	}
	return app, nil
}

func (a *QuicBaaSIAMAdapter) DeleteApp(ctx context.Context, tenantID, clientID string) error {
	if _, err := a.GetApp(ctx, tenantID, clientID); err != nil {
		return err
	}
	if err := a.client.App().Delete(iamTenantContext(ctx, tenantID), tenantID, clientID); err != nil {
		// An application deleted after the check above answers the same
		// miss as one that was never there.
		if missErr := a.appMissError(ctx, tenantID, clientID, err); missErr != nil {
			return missErr
		}
		return err
	}
	return nil
}

func (a *QuicBaaSIAMAdapter) RotateAppSecret(ctx context.Context, tenantID, clientID string) (*RotateSecretResponse, error) {
	// The upstream rotate reply carries no name: fetch the app first, which
	// also refuses a missing or foreign app before any secret rotates.
	app, err := a.GetApp(ctx, tenantID, clientID)
	if err != nil {
		return nil, err
	}
	resp, err := a.client.App().RotateSecret(iamTenantContext(ctx, tenantID), tenantID, clientID)
	if err != nil {
		// An application deleted after the read above answers the same
		// miss as one that was never there.
		if missErr := a.appMissError(ctx, tenantID, clientID, err); missErr != nil {
			return nil, missErr
		}
		return nil, a.appOperationUnsupported(opRotateAppSecret, "app secret rotation", err)
	}
	return &RotateSecretResponse{
		ClientID:     resp.ClientID,
		Name:         app.Name,
		ClientSecret: resp.ClientSecret,
	}, nil
}

// -----------------------------------------------------------------------------
// Translation helpers.
// -----------------------------------------------------------------------------

func encodeTenantSettings(s *TenantSettings) map[string]string {
	if s == nil {
		return nil
	}
	out := map[string]string{}
	if s.MaxUsers > 0 {
		out["max_users"] = intToString(int64(s.MaxUsers))
	}
	if s.MFARequired {
		out["mfa_required"] = "true"
	}
	return out
}

func decodeTenantSettings(m map[string]string) *TenantSettings {
	if len(m) == 0 {
		return nil
	}
	out := &TenantSettings{}
	if v, ok := m["max_users"]; ok {
		out.MaxUsers = int32(parseInt(v))
	}
	if v, ok := m["mfa_required"]; ok && v == "true" {
		out.MFARequired = true
	}
	return out
}

func decodeTenant(t *iamsdk.Tenant) *TenantResponse {
	if t == nil {
		return nil
	}
	resp := &TenantResponse{
		ID:       t.ID,
		Name:     t.Name,
		Settings: decodeTenantSettings(t.Settings),
	}
	if !t.CreatedAt.IsZero() {
		ts := t.CreatedAt
		resp.CreatedAt = &ts
	}
	if !t.UpdatedAt.IsZero() {
		ts := t.UpdatedAt
		resp.UpdatedAt = &ts
	}
	return resp
}

func decodePolicy(tenantID string, p *iamsdk.Policy) *PolicyResponse {
	if p == nil {
		return nil
	}
	resp := &PolicyResponse{
		Name:        p.Name,
		TenantID:    tenantID,
		Description: p.Description,
		Priority:    int32(p.Priority),
		SpecYAML:    string(p.SpecYAML),
		Labels:      p.Labels,
	}
	if !p.CreatedAt.IsZero() {
		ts := p.CreatedAt
		resp.CreatedAt = &ts
	}
	if !p.UpdatedAt.IsZero() {
		ts := p.UpdatedAt
		resp.UpdatedAt = &ts
	}
	return resp
}

func decodeApp(tenantID string, app *iamsdk.Application) *AppResponse {
	if app == nil {
		return nil
	}
	grants := make([]string, 0, len(app.GrantTypes))
	for _, g := range app.GrantTypes {
		grants = append(grants, g.String())
	}
	resp := &AppResponse{
		ClientID:       app.ClientID,
		TenantID:       tenantID,
		Name:           app.Name,
		RedirectURIs:   app.RedirectURIs,
		GrantTypes:     grants,
		ResponseTypes:  app.ResponseTypes,
		ResourcePrefix: app.ResourcePrefix,
	}
	if !app.CreatedAt.IsZero() {
		ts := app.CreatedAt
		resp.CreatedAt = &ts
	}
	if !app.UpdatedAt.IsZero() {
		ts := app.UpdatedAt
		resp.UpdatedAt = &ts
	}
	return resp
}

// -----------------------------------------------------------------------------
// PEP adapter.
// -----------------------------------------------------------------------------

// QuicBaaSPEPAdapter wraps quicbaassdk.IAMPEPClient as restiam.PEPClient.
type QuicBaaSPEPAdapter struct {
	pep iamsdk.PEPClient
}

// NewQuicBaaSPEPAdapter wraps the supplied PEP client.
func NewQuicBaaSPEPAdapter(pep quicbaassdk.IAMPEPClient) *QuicBaaSPEPAdapter {
	return &QuicBaaSPEPAdapter{pep: pep}
}

// Check delegates to iamsdk.PEPClient.Check.
func (a *QuicBaaSPEPAdapter) Check(ctx context.Context, req *iamsdk.CheckRequest) (*iamsdk.CheckResponse, error) {
	return a.pep.Check(ctx, req)
}

// -----------------------------------------------------------------------------
// Compile-time interface assertions.
// -----------------------------------------------------------------------------

var (
	_ IAMClient = (*QuicBaaSIAMAdapter)(nil)
	_ PEPClient = (*QuicBaaSPEPAdapter)(nil)
)
