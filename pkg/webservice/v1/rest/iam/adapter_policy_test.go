package iam

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingPolicies is an upstream policy client with the pinned embedded
// transport's contracts: List applies Limit to the head of the collection
// and returns no cursor and no TotalCount. It records what reaches it.
type recordingPolicies struct {
	iamsdk.PolicyClient
	policies  []iamsdk.Policy
	creates   int
	created   []*iamsdk.CreatePolicyRequest
	updates   []*iamsdk.UpdatePolicyRequest
	listLimit []int
	tested    []*iamsdk.TestPolicyRequest
	simulated []*iamsdk.SimulateRequest
	simTenant string
	// orders, when set, gives the policy names List returns on each call
	// (call i answers orders[i]), as a map-backed upstream may reorder them.
	orders [][]string
	// pageSize, when set, makes List answer at most pageSize policies a
	// call with a NextCursor (the index of the next policy) while more
	// remain, as a cursor-paging upstream does; listCursors records the
	// cursor each call carried.
	pageSize    int
	listCursors []string
}

func (p *recordingPolicies) Create(_ context.Context, _ string, req *iamsdk.CreatePolicyRequest) (*iamsdk.Policy, error) {
	p.creates++
	p.created = append(p.created, req)
	return &iamsdk.Policy{Name: req.Name}, nil
}

func (p *recordingPolicies) List(_ context.Context, _ string, req *iamsdk.ListPoliciesRequest) (*iamsdk.ListPoliciesResponse, error) {
	p.listLimit = append(p.listLimit, req.Limit)
	if call := len(p.listLimit) - 1; call < len(p.orders) {
		out := make([]iamsdk.Policy, 0, len(p.orders[call]))
		for _, n := range p.orders[call] {
			out = append(out, iamsdk.Policy{Name: n})
		}
		return &iamsdk.ListPoliciesResponse{Policies: out}, nil
	}
	p.listCursors = append(p.listCursors, req.Cursor)
	if p.pageSize > 0 {
		start := 0
		if req.Cursor != "" {
			n, err := strconv.Atoi(req.Cursor)
			if err != nil {
				return nil, err
			}
			start = n
		}
		end := min(start+p.pageSize, len(p.policies))
		resp := &iamsdk.ListPoliciesResponse{Policies: append([]iamsdk.Policy(nil), p.policies[start:end]...)}
		if end < len(p.policies) {
			resp.NextCursor, resp.HasMore = strconv.Itoa(end), true
		}
		return resp, nil
	}
	end := len(p.policies)
	if req.Limit > 0 && req.Limit < end {
		end = req.Limit
	}
	return &iamsdk.ListPoliciesResponse{Policies: append([]iamsdk.Policy(nil), p.policies[:end]...)}, nil
}

func (p *recordingPolicies) Test(_ context.Context, _ string, req *iamsdk.TestPolicyRequest) (*iamsdk.TestPolicyResponse, error) {
	p.tested = append(p.tested, req)
	return &iamsdk.TestPolicyResponse{}, nil
}

// Simulate answers the tenant-wide decision: allowed when the subject holds
// the "reader" role and the action is "read".
func (p *recordingPolicies) Simulate(_ context.Context, tenantID string, req *iamsdk.SimulateRequest) (*iamsdk.SimulateResponse, error) {
	p.simulated = append(p.simulated, req)
	p.simTenant = tenantID
	if req.Action == "read" && slices.Contains(req.Subject.Roles, "reader") {
		return &iamsdk.SimulateResponse{Allowed: true, Effect: iamsdk.EffectAllow,
			MatchedPolicies: []string{"readers"}, MatchedRules: []string{"read-all"}, EvaluationTimeNs: 42}, nil
	}
	return &iamsdk.SimulateResponse{Allowed: false, Effect: iamsdk.EffectDeny}, nil
}

type recordingPolicyClient struct {
	*cov964Client
	policies *recordingPolicies
}

func (c *recordingPolicyClient) Policy() iamsdk.PolicyClient { return c.policies }

func newRecordingAdapter() (*QuicBaaSIAMAdapter, *recordingPolicies) {
	up := &recordingPolicies{}
	return NewQuicBaaSIAMAdapter(&recordingPolicyClient{cov964Client: cov964NewClient(), policies: up}), up
}

// A rule carrying when/unless is refused before the upstream is called: the
// pinned upstream persists only the flat Rules, which carry no conditions,
// so a conditional allow would be stored as an unconditional one.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesConditions(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"when":   "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n      when:\n        - attr: mfa\n",
		"unless": "rules:\n  - name: r\n    effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n    unless:\n      - attr: guest\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), name)
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
		Name: "p", SpecYAML: "rules:\n  - name: r\n    effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n",
	})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
}

func (p *recordingPolicies) Update(_ context.Context, _ string, name string, req *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	p.updates = append(p.updates, req)
	// A backend that keeps the flat Rules replies with the ones it stored.
	return &iamsdk.Policy{Name: name, Rules: req.Rules}, nil
}

// A rule field the flat translation does not know (a conditions mapping)
// and a rule whose known field has the wrong type are both refused before
// the upstream is called: neither may be stored as an unconditional allow
// or replaced by the default deny rule.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownOrMalformedRuleFields(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"conditions mapping": "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n      conditions:\n        mfa: true\n",
		"scalar actions":     "rules:\n  - name: r\n    effect: allow\n    actions: read\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
}

// A description-only update over REST leaves the stored priority alone; a
// body naming priority 0 still sets it.
func TestQuicBaaSIAMAdapter_UpdatePolicyKeepsOmittedPriority(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	var onlyDesc, zeroPrio UpdatePolicyRequest
	require.NoError(t, json.Unmarshal([]byte(`{"description":"d"}`), &onlyDesc))
	require.NoError(t, json.Unmarshal([]byte(`{"priority":0}`), &zeroPrio))
	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &onlyDesc)
	require.NoError(t, err)
	_, err = adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &zeroPrio)
	require.NoError(t, err)
	require.Len(t, up.updates, 2)
	require.NotNil(t, up.updates[0].Description)
	assert.Equal(t, "d", *up.updates[0].Description)
	assert.Nil(t, up.updates[0].Priority, "an omitted priority must not be sent")
	assert.Nil(t, up.updates[1].Description, "an omitted description must not be sent")
	require.NotNil(t, up.updates[1].Priority)
	assert.Equal(t, 0, *up.updates[1].Priority)
}

// TestQuicBaaSIAMAdapter_UpdatePolicySpecYAMLReplacesRules: an update
// carrying spec_yaml is no longer a 400. Its rules replace the policy's
// through the SDK's Rules, and the reply's spec_yaml is written from the
// stored rules, so it reads back as the document that was sent.
func TestQuicBaaSIAMAdapter_UpdatePolicySpecYAMLReplacesRules(t *testing.T) {
	adapter, up := newRecordingAdapter()
	spec := "spec:\n  rules:\n    - name: no-writes\n      effect: deny\n      actions:\n        - write\n      resources:\n        - devices/*\n"
	resp, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &UpdatePolicyRequest{SpecYAML: spec})
	require.NoError(t, err)
	require.Len(t, up.updates, 1)
	assert.Equal(t, []iamsdk.Rule{{
		Name: "no-writes", Effect: iamsdk.EffectDeny,
		Actions:   []iamsdk.ActionMatcher{{Pattern: "write"}},
		Resources: []iamsdk.ResourceMatcher{{Pattern: "devices/*"}},
	}}, up.updates[0].Rules)
	assert.Equal(t, "name: p\n"+spec, resp.SpecYAML, "the read-back document names its policy")
}

// TestQuicBaaSIAMAdapter_PolicyDocumentMetadata: the top-level name,
// description and priority of docs/iam/configuration.md are accepted with
// a supported rule. A document priority fills an omitted request priority;
// a document name or priority that contradicts the request is a 400, and a
// rule constraint the backend cannot hold is still refused.
func TestQuicBaaSIAMAdapter_PolicyDocumentMetadata(t *testing.T) {
	const rule = "spec:\n  rules:\n    - effect: allow\n      actions: [\"*\"]\n      resources: [\"*\"]\n"
	const doc = "name: admin-access\ndescription: Allow admins full access\npriority: 100\n" + rule

	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "admin-access", SpecYAML: doc})
	require.NoError(t, err, "documented top-level metadata must be accepted")
	require.Len(t, up.created, 1)
	assert.Equal(t, 100, up.created[0].Priority, "the document's priority fills the omitted request field")

	_, err = adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "admin-access", Priority: 100, SpecYAML: doc})
	require.NoError(t, err, "a matching request priority is accepted")

	for name, req := range map[string]*CreatePolicyRequest{
		"name differs":     {Name: "other", SpecYAML: doc},
		"priority differs": {Name: "admin-access", Priority: 5, SpecYAML: doc},
		"conditional rule": {Name: "admin-access", SpecYAML: doc + "      when: {ip: 10.0.0.0/8}\n"},
	} {
		adapter, up := newRecordingAdapter()
		_, err := adapter.CreatePolicy(context.Background(), "tenant-a", req)
		var bad ErrInvalidRequestBody
		require.ErrorAs(t, err, &bad, name)
		assert.Zero(t, up.creates, name)
	}

	adapter, up = newRecordingAdapter()
	_, err = adapter.UpdatePolicy(context.Background(), "tenant-a", "admin-access", &UpdatePolicyRequest{SpecYAML: doc})
	require.NoError(t, err)
	require.Len(t, up.updates, 1)
	require.NotNil(t, up.updates[0].Priority)
	assert.Equal(t, 100, *up.updates[0].Priority, "an update takes the document's priority when the request omits it")
	_, err = adapter.UpdatePolicy(context.Background(), "tenant-a", "other", &UpdatePolicyRequest{SpecYAML: doc})
	var bad ErrInvalidRequestBody
	require.ErrorAs(t, err, &bad, "a document naming another policy is refused on update")
}

// An explicit zero priority in a create body is a priority the caller
// chose, not an omitted field: it must not be silently replaced by the
// document's.
func TestQuicBaaSIAMAdapter_CreatePolicyExplicitZeroPriorityConflicts(t *testing.T) {
	const doc = "name: admin-access\npriority: 100\nspec:\n  rules:\n    - effect: allow\n      actions: [\"*\"]\n      resources: [\"*\"]\n"
	body, err := json.Marshal(map[string]any{"name": "admin-access", "priority": 0, "spec_yaml": doc})
	require.NoError(t, err)
	var req CreatePolicyRequest
	require.NoError(t, json.Unmarshal(body, &req))
	adapter, up := newRecordingAdapter()
	_, err = adapter.CreatePolicy(context.Background(), "tenant-a", &req)
	var bad ErrInvalidRequestBody
	require.ErrorAs(t, err, &bad, "an explicit zero priority conflicts with the document's 100")
	assert.Zero(t, up.creates)
}

// TestQuicBaaSIAMAdapter_UpdatePolicyRefusesWhatCreateRefuses: an update's
// spec_yaml passes the create checks, so a conditional rule is still a 400
// and never reaches the upstream.
func TestQuicBaaSIAMAdapter_UpdatePolicyRefusesWhatCreateRefuses(t *testing.T) {
	adapter, up := newRecordingAdapter()
	spec := "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n      when: {ip: 10.0.0.0/8}\n"
	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "p", &UpdatePolicyRequest{SpecYAML: spec})
	var bad ErrInvalidRequestBody
	require.ErrorAs(t, err, &bad)
	assert.Empty(t, up.updates)
}

// TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownEffect pins that a rule
// effect other than allow or deny is refused before anything is created: the
// pinned upstream persists the translated Rules only, so a `DENY` rule would
// otherwise be stored as an allow rule.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownEffect(t *testing.T) {
	t.Parallel()
	spec := func(effect string) string {
		return "rules:\n  - name: r1\n    effect: \"" + effect + "\"\n    actions: [\"read\"]\n    resources: [\"*\"]\n"
	}
	for _, effect := range []string{"DENY", "Deny", "block", ""} {
		t.Run("bad/"+effect, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec(effect)})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), `"r1"`)
			assert.Contains(t, err.Error(), `"`+effect+`"`)
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
	for _, effect := range []string{"deny", "allow"} {
		t.Run("ok/"+effect, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec(effect)})
			require.NoError(t, err)
			assert.Equal(t, 1, up.creates)
		})
	}
}

// A supplied document with no rules under spec.rules or rules would be
// stored upstream as a wildcard deny; it is refused before the upstream.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesADocumentWithNoRules(t *testing.T) {
	t.Parallel()
	for name, spec := range map[string]string{
		"metadata only":    "metadata:\n  name: p\n",
		"empty rules":      "rules: []\n",
		"empty spec rules": "spec:\n  rules: []\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "no rules")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}
}

// A document with rules under both spec.rules and rules is refused before
// the upstream: only one collection would be installed, so a deny in the
// other would be validated and then silently dropped.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesBothRuleCollections(t *testing.T) {
	t.Parallel()
	spec := "spec:\n  rules:\n    - effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n" +
		"rules:\n  - effect: deny\n    actions: [\"read\"]\n    resources: [\"secret\"]\n"
	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
	require.Error(t, err)
	assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
	assert.Contains(t, err.Error(), "both spec.rules and rules")
	assert.Zero(t, up.creates, "no policy may be created")
}

// A YAML stream with a second document would have only its first document
// validated and installed: a deny in the later document would vanish while
// CreatePolicy reports success. The adapter refuses the stream.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesMultipleDocuments(t *testing.T) {
	t.Parallel()
	spec := "spec:\n  rules:\n    - effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n" +
		"---\nspec:\n  rules:\n    - effect: deny\n      actions: [\"read\"]\n      resources: [\"secret\"]\n"
	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
	require.Error(t, err)
	assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
	assert.Contains(t, err.Error(), "one YAML document")
	assert.Zero(t, up.creates, "no policy may be created")
}

// TestQuicBaaSIAMAdapter_CreatePolicyRefusesSubjects: the pinned backend
// stores only the flat rules and drops the subject selector, and an empty
// selector matches every subject, so a subject-scoped policy would grant its
// rules to everyone. CreatePolicy refuses it before anything is created.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesSubjects(t *testing.T) {
	t.Parallel()
	const rule = "  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n"
	for name, spec := range map[string]string{
		"spec roles":     "spec:\n  subjects:\n    roles: [reader]\n" + rule,
		"top-level":      "subjects:\n  users: [u1]\nrules:\n  - name: r\n    effect: allow\n    actions: [read]\n    resources: [\"*\"]\n",
		"spec any":       "spec:\n  subjects:\n    any: true\n" + rule,
		"spec attribute": "spec:\n  subjects:\n    match: {dept: eng}\n" + rule,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "subjects")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{
		Name: "p", SpecYAML: "spec:\n  subjects: {}\n" + rule,
	})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
}

// A subject selector that is not a mapping must be refused, not read as no
// selector: the rules parser ignores subjects, so the allow rule would reach
// the upstream and apply to every subject.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesMalformedSubjects(t *testing.T) {
	t.Parallel()
	const rule = "  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n"
	for name, spec := range map[string]string{
		"spec list":   "spec:\n  subjects: [reader]\n" + rule,
		"spec scalar": "spec:\n  subjects: reader\n" + rule,
		// The rules decode on their own while the selector does not: the
		// guard must refuse, never fall through to a selector-less create.
		"spec undecodable": "spec:\n  subjects: !!int not-an-int\n" + rule,
		"top-level list":   "subjects: [u1]\nrules:\n  - name: r\n    effect: allow\n    actions: [read]\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Contains(t, err.Error(), "subjects")
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	for name, spec := range map[string]string{
		"absent":    "spec:\n" + rule,
		"empty map": "spec:\n  subjects: {}\n" + rule,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.NoError(t, err)
			assert.Equal(t, 1, up.creates)
		})
	}
}

// A misspelled policy-level selector decodes into nothing the subject guard
// sees, while the rules stay valid: the backend would then store them for
// every subject. Every key the translation does not know is refused.
func TestQuicBaaSIAMAdapter_CreatePolicyRefusesUnknownPolicyKeys(t *testing.T) {
	t.Parallel()
	const rule = "  rules:\n    - name: r\n      effect: allow\n      actions: [read]\n      resources: [\"*\"]\n"
	for name, spec := range map[string]string{
		"spec subject":      "spec:\n  subject:\n    users: [u1]\n" + rule,
		"spec Subjects":     "spec:\n  Subjects:\n    users: [u1]\n" + rule,
		"misspelled rules":  "rule:\n  - effect: allow\n    actions: [\"read\"]\n    resources: [\"*\"]\n",
		"top-level subject": "subject:\n  users: [u1]\nrules:\n  - name: r\n    effect: allow\n    actions: [read]\n    resources: [\"*\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			adapter, up := newRecordingAdapter()
			_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
			require.Error(t, err)
			assert.ErrorAs(t, err, new(ErrInvalidRequestBody))
			assert.Zero(t, up.creates, "no create may reach the upstream")
		})
	}

	// The keys a policy document carries besides its rules still pass.
	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: "apiVersion: iam/v1\nkind: Policy\nmetadata:\n  name: p\nspec:\n  description: d\n" + rule})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
}

// A rule may reuse an anchor an earlier rule defines; the whole-document
// parser resolves it, so validation must too.
func TestQuicBaaSIAMAdapter_CreatePolicyAcceptsAliasSharedByRules(t *testing.T) {
	t.Parallel()
	spec := "spec:\n  rules:\n" +
		"    - name: a\n      effect: allow\n      actions: &acts [read, list]\n      resources: &res [\"docs/*\"]\n" +
		"    - name: b\n      effect: deny\n      actions: *acts\n      resources: *res\n"
	adapter, up := newRecordingAdapter()
	_, err := adapter.CreatePolicy(context.Background(), "tenant-a", &CreatePolicyRequest{Name: "p", SpecYAML: spec})
	require.NoError(t, err)
	assert.Equal(t, 1, up.creates)
	rules := parsePolicyRulesFromYAML(spec)
	require.Len(t, rules, 2)
	assert.Len(t, rules[1].Actions, 2)
	assert.Len(t, rules[1].Resources, 1)
}

// Paging is done over the whole collection: the upstream supplies no cursor
// and no total, so the adapter asks for everything and slices it.
func TestQuicBaaSIAMAdapter_ListPoliciesWithoutCursor(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	for _, n := range []string{"p1", "p2", "p3", "p4", "p5"} {
		up.policies = append(up.policies, iamsdk.Policy{Name: n})
	}
	resp, err := adapter.ListPolicies(context.Background(), "tenant-a", 2, 2)
	require.NoError(t, err)
	var names []string
	for _, p := range resp.Policies {
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{"p3", "p4"}, names)
	assert.Equal(t, int64(5), resp.Total)
	assert.Equal(t, []int{0}, up.listLimit, "one unlimited upstream list")

	resp, err = adapter.ListPolicies(context.Background(), "tenant-a", 2, 9)
	require.NoError(t, err)
	assert.Empty(t, resp.Policies)
	assert.Equal(t, int64(5), resp.Total)
}

// The upstream's memory storage ranges over a map, so each List may return
// the policies in another order; the pages are cut from a name-sorted copy,
// so consecutive pages neither repeat nor omit a policy.
func TestQuicBaaSIAMAdapter_ListPoliciesSortsByNameAcrossPages(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	up.orders = [][]string{
		{"p5", "p3", "p1", "p4", "p2"},
		{"p2", "p4", "p5", "p1", "p3"},
		{"p4", "p1", "p3", "p2", "p5"},
	}
	var names []string
	for _, offset := range []int32{0, 2, 4} {
		resp, err := adapter.ListPolicies(context.Background(), "tenant-a", 2, offset)
		require.NoError(t, err)
		assert.Equal(t, int64(5), resp.Total)
		for _, p := range resp.Policies {
			names = append(names, p.Name)
		}
	}
	assert.Equal(t, []string{"p1", "p2", "p3", "p4", "p5"}, names)
}

// An upstream that pages with a cursor must have every page consumed
// before the collection is sorted, counted and sliced: otherwise the
// policies past its first page vanish and an offset into them is empty.
func TestQuicBaaSIAMAdapter_ListPoliciesFollowsUpstreamCursor(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()
	up.pageSize = 2
	for _, n := range []string{"p5", "p3", "p1", "p4", "p2"} {
		up.policies = append(up.policies, iamsdk.Policy{Name: n})
	}

	all, err := adapter.ListPolicies(context.Background(), "tenant-a", 0, 0)
	require.NoError(t, err)
	assert.Equal(t, int64(5), all.Total)
	var names []string
	for _, p := range all.Policies {
		names = append(names, p.Name)
	}
	assert.Equal(t, []string{"p1", "p2", "p3", "p4", "p5"}, names)
	assert.Equal(t, []string{"", "2", "4"}, up.listCursors, "each returned cursor is followed")

	tail, err := adapter.ListPolicies(context.Background(), "tenant-a", 2, 4)
	require.NoError(t, err)
	assert.Equal(t, int64(5), tail.Total)
	require.Len(t, tail.Policies, 1)
	assert.Equal(t, "p5", tail.Policies[0].Name)
}

// TestPolicy evaluates against the named policy; the pinned SDK refuses a
// request without one, so a request naming none is refused explicitly.
// TestPolicy asks the IAM service for the tenant-wide decision (Simulate),
// carrying the subject, its roles, groups and attributes, and the request
// context; the decision and the first matched policy and rule come back.
func TestQuicBaaSIAMAdapter_TestPolicyEvaluatesThroughTheIAMService(t *testing.T) {
	t.Parallel()
	adapter, up := newRecordingAdapter()

	allowed, err := adapter.TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		SubjectID: "u1", Roles: []string{"reader"}, Groups: []string{"g1"},
		Action: "read", Resource: "doc/1",
		Context: map[string]string{"ip": "10.0.0.1"}, Attributes: map[string]string{"dept": "eng"},
	})
	require.NoError(t, err)
	assert.True(t, allowed.Allowed)
	assert.Equal(t, "readers", allowed.MatchedPolicy)
	assert.Equal(t, "read-all", allowed.MatchedRule)
	assert.Equal(t, int64(42), allowed.EvaluationTimeNs)

	require.Len(t, up.simulated, 1)
	got := up.simulated[0]
	assert.Equal(t, "tenant-a", up.simTenant)
	assert.Equal(t, "u1", got.Subject.ID)
	assert.Equal(t, []string{"g1"}, got.Subject.Groups)
	assert.Equal(t, "eng", got.Subject.Attributes["dept"])
	assert.Equal(t, "10.0.0.1", got.Context["ip"])
	assert.Equal(t, "doc/1", got.Resource)
	assert.Empty(t, up.tested, "the named-policy Test is not used")

	denied, err := adapter.TestPolicy(context.Background(), "tenant-a", &TestPolicyRequest{
		SubjectID: "u2", Action: "write", Resource: "doc/1",
	})
	require.NoError(t, err)
	assert.False(t, denied.Allowed)
	assert.Empty(t, denied.MatchedPolicy)

	typ := reflect.TypeOf(TestPolicyRequest{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		assert.False(t, strings.HasPrefix(f.Tag.Get("json"), "policy_name"),
			"TestPolicyRequest.%s carries a REST-only policy_name the SDK request lacks", f.Name)
	}
}
