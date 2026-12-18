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
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// supportTenant is the tenant the former write-based probe addressed.
const supportTenant = "system"

// supportProbeName is the name the former write-based probe used for the
// policy and app it addressed.
const supportProbeName = "capability-probe-does-not-exist"

// embeddedIAM starts a real in-memory QuicBaaS and returns its IAM SDK
// client (embedded transport) and its factory, with the system tenant
// present.
func embeddedIAM(t *testing.T) (iamsdk.Client, *quicbaas.Factory) {
	t.Helper()
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NoError(t, f.Start(ctx))
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	client := f.SDK().Identity().IAM()
	if _, err := client.Tenant().Get(ctx, supportTenant); err != nil {
		_, err = NewQuicBaaSIAMAdapter(client).CreateTenant(ctx, &CreateTenantRequest{ID: supportTenant, Name: supportTenant})
		require.NoError(t, err)
	}
	return client, f
}

// writeRecordingClient is the real embedded IAM client with every call of
// the four backend-dependent operations recorded before it is passed on.
type writeRecordingClient struct {
	iamsdk.Client
	mu    sync.Mutex
	calls []string
}

func (c *writeRecordingClient) record(call string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
}

func (c *writeRecordingClient) recorded() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func (c *writeRecordingClient) Policy() iamsdk.PolicyClient {
	return recordingPolicies{PolicyClient: c.Client.Policy(), rec: c}
}

func (c *writeRecordingClient) App() iamsdk.AppClient {
	return recordingApps{AppClient: c.Client.App(), rec: c}
}

type recordingPolicies struct {
	iamsdk.PolicyClient
	rec *writeRecordingClient
}

func (p recordingPolicies) Update(ctx context.Context, tenantID, name string, req *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	p.rec.record("Policy.Update " + tenantID + "/" + name)
	return p.PolicyClient.Update(ctx, tenantID, name, req)
}

func (p recordingPolicies) Validate(ctx context.Context, tenantID string, policy *iamsdk.Policy) (*iamsdk.ValidationResult, error) {
	p.rec.record("Policy.Validate " + tenantID)
	return p.PolicyClient.Validate(ctx, tenantID, policy)
}

type recordingApps struct {
	iamsdk.AppClient
	rec *writeRecordingClient
}

func (a recordingApps) Update(ctx context.Context, tenantID, clientID string, req *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	a.rec.record("App.Update " + tenantID + "/" + clientID)
	return a.AppClient.Update(ctx, tenantID, clientID, req)
}

func (a recordingApps) RotateSecret(ctx context.Context, tenantID, clientID string) (*iamsdk.RotateSecretResponse, error) {
	a.rec.record("App.RotateSecret " + tenantID + "/" + clientID)
	return a.AppClient.RotateSecret(ctx, tenantID, clientID)
}

func passAuthz() Authorization {
	pass := func(h http.Handler) http.Handler { return h }
	return Authorization{Authenticate: pass, RequireAdmin: pass, RequireSystemTenant: pass, RequireOwnTenant: pass}
}

// capabilityGates registers the flat and tenant-explicit IAM routes on a
// real router over adapter and reads every route's capability gate, as
// the capabilities endpoint does.
func capabilityGates(t *testing.T, adapter IAMClient) map[string]bool {
	t.Helper()
	r := &IAMRouter{handlers: NewIAMHandlers(nil, adapter, &mockPEPClient{}, nil), authz: passAuthz()}
	router := mux.NewRouter()
	r.registerFlatRoutes(router)
	r.registerPolicyRoutes(router)
	r.registerAppRoutes(router)
	gated := map[string]bool{}
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		tpl, _ := route.GetPathTemplate()
		methods, _ := route.GetMethods()
		if gate, ok := route.GetHandler().(interface {
			CapabilityUnimplemented(context.Context) bool
		}); ok {
			gated[methods[0]+" "+tpl] = gate.CapabilityUnimplemented(context.Background())
		}
		return nil
	}))
	return gated
}

// Finding P0: a capabilities read issues no IAM operation call at all,
// so an existing policy and app named like the former probe stay as they
// are (the app's secret is not rotated), over the real embedded backend
// and over a client the adapter cannot classify.
func TestCapabilitiesRead_IssuesNoBackendWrite(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	_, err := client.Policy().Create(ctx, supportTenant, &iamsdk.CreatePolicyRequest{
		Name: supportProbeName, Description: "keep me", Enabled: true,
		Rules: []iamsdk.Rule{{Name: "r", Effect: iamsdk.EffectAllow, Actions: []iamsdk.ActionMatcher{{Pattern: "read"}}, Resources: []iamsdk.ResourceMatcher{{Pattern: "*"}}}},
	})
	require.NoError(t, err)
	app, err := client.App().Register(ctx, supportTenant, &iamsdk.RegisterAppRequest{Name: supportProbeName, Type: iamsdk.ApplicationTypeService, GrantTypes: []iamsdk.GrantType{iamsdk.ParseGrantType("client_credentials")}})
	require.NoError(t, err)
	policyBefore, err := client.Policy().Get(ctx, supportTenant, supportProbeName)
	require.NoError(t, err)
	appBefore, err := client.App().Get(ctx, supportTenant, app.ClientID)
	require.NoError(t, err)

	rec := &writeRecordingClient{Client: client}
	capabilityGates(t, NewQuicBaaSIAMAdapter(rec))
	capabilityGates(t, NewQuicBaaSIAMAdapter(client))
	assert.Empty(t, rec.recorded(), "a capabilities read must not call a backend-dependent IAM operation")

	policyAfter, err := client.Policy().Get(ctx, supportTenant, supportProbeName)
	require.NoError(t, err)
	appAfter, err := client.App().Get(ctx, supportTenant, app.ClientID)
	require.NoError(t, err)
	assert.Equal(t, policyBefore, policyAfter)
	assert.Equal(t, appBefore, appAfter)
}

// The adapter's embedded method table matches the real embedded
// transport: every operation it reports unsupported is unknown to the
// transport's dispatch (which answers before any handler runs).
func TestSupportsOperation_EmbeddedTableMatchesTransport(t *testing.T) {
	ctx := context.Background()
	client, f := embeddedIAM(t)
	adapter := NewQuicBaaSIAMAdapter(client)
	for _, op := range []string{opValidatePolicy, opUpdatePolicy, opUpdateApp, opRotateAppSecret, opTestPolicy} {
		method, ok := backendMethods[op]
		require.True(t, ok, op)
		_, err := f.SDK().Transport().Request(ctx, method.service, method.method, nil)
		assert.Equal(t, isUnknownMethod(err), !adapter.supportsOperation(ctx, op), op)
	}
	assert.True(t, adapter.supportsOperation(ctx, "GetApp"), "an operation outside the table is served")
}

// The pinned IAM SDK has no groups: every group route, flat and
// tenant-explicit, is reported unimplemented on the embedded and on a
// remote backend, so the console never offers a group control that fails.
func TestCapabilities_GroupRoutesUnimplemented(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	for name, adapter := range map[string]*QuicBaaSIAMAdapter{
		"embedded": NewQuicBaaSIAMAdapter(client),
		"remote":   NewQuicBaaSIAMAdapter(iamtransport.State(client, false)),
	} {
		assert.False(t, adapter.supportsOperation(ctx, opGroups), name)
		r := &IAMRouter{handlers: NewIAMHandlers(nil, adapter, &mockPEPClient{}, nil), authz: passAuthz()}
		router := mux.NewRouter()
		r.registerFlatRoutes(router)
		r.registerGroupRoutes(router)
		groups := 0
		require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			tpl, _ := route.GetPathTemplate()
			if !strings.Contains(tpl, "/groups") {
				return nil
			}
			groups++
			gate, ok := route.GetHandler().(interface {
				CapabilityUnimplemented(context.Context) bool
			})
			require.True(t, ok, "%s: %s is capability-gated", name, tpl)
			assert.True(t, gate.CapabilityUnimplemented(ctx), "%s: %s is reported unimplemented", name, tpl)
			return nil
		}))
		assert.Equal(t, 14, groups, name)
	}
}

// The embedded server's answer to a real TestPolicy call matches what
// /capabilities advertises for it: a named, stored policy and a full test
// case still reach a backend without the method, so Run test must be off.
func TestTestPolicy_EmbeddedAnswerMatchesCapability(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	adapter := NewQuicBaaSIAMAdapter(client)
	_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{
		Name:     "test-policy-capability",
		SpecYAML: "spec:\n  rules:\n    - name: r\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n",
	})
	require.NoError(t, err)
	_, err = adapter.TestPolicy(ctx, supportTenant, &TestPolicyRequest{
		PolicyName: "test-policy-capability",
		SubjectID:  "user:bob",
		Action:     "read",
		Resource:   "kv://x",
	})
	assert.Equal(t, err == nil, adapter.supportsOperation(ctx, opTestPolicy), "TestPolicy err: %v", err)
}

// inventoryClaimingClient has a SupportsMethod lookup that claims every
// method: the platform defines no such inventory contract, so the adapter
// never asks it.
type inventoryClaimingClient struct {
	iamsdk.Client
	calls int
}

func (c *inventoryClaimingClient) SupportsMethod(_ context.Context, _, _ string) (bool, error) {
	c.calls++
	return true, nil
}

// TestSupportsOperation_NoPlatformMethodInventory: remote discovery belongs
// in the upstream SDK, which the pinned version does not offer; a client's
// own SupportsMethod lookup is not a platform contract, so it is never
// called: a client the adapter cannot place is not advertised whatever such
// a lookup claims, and a remote backend is served until it refuses an
// operation (TestSupportsOperation_RemoteLearnsRefusal).
func TestSupportsOperation_NoPlatformMethodInventory(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	claiming := &inventoryClaimingClient{Client: client}
	unplaced := NewQuicBaaSIAMAdapter(claiming)
	remote := NewQuicBaaSIAMAdapter(iamtransport.State(claiming, false))
	for op := range backendMethods {
		assert.False(t, unplaced.supportsOperation(ctx, op), "%s is not advertised from a client's own lookup", op)
		assert.True(t, remote.supportsOperation(ctx, op), "a remote service is offered %s until it refuses it", op)
	}
	assert.Zero(t, claiming.calls, "no platform-defined inventory call is made")
}

// TestRouter_ClientWithoutDiscoveryIsUnsupported: a client exposing only
// IAMClient (no operationSupport) gives no affirmative answer, so every
// backend-dependent route is reported unsupported, never enabled.
func TestRouter_ClientWithoutDiscoveryIsUnsupported(t *testing.T) {
	var client IAMClient = &mockIAMClient{}
	_, discovers := client.(operationSupport)
	require.False(t, discovers, "the fixture has no capability discovery")
	gates := capabilityGates(t, client)
	require.Len(t, gates, 17, "every backend-dependent route, the seven flat group routes among them, carries a capability gate")
	for route, unimplemented := range gates {
		assert.True(t, unimplemented, "%s is reported unsupported", route)
	}
}

// A client the adapter cannot place (a wrapper hiding the SDK client's
// transport) gets no backend-dependent operation unless the constructor is
// told the transport's support; operations outside the table stay served.
func TestSupportsOperation_UnrecognizedClientNeedsExplicitSupport(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	wrapped := &createCapturingClient{Client: client}

	unknown := NewQuicBaaSIAMAdapter(wrapped)
	for _, op := range []string{opValidatePolicy, opUpdatePolicy, opUpdateApp, opRotateAppSecret, opTestPolicy} {
		assert.False(t, unknown.supportsOperation(ctx, op), "unknown support disables %s", op)
	}
	assert.True(t, unknown.supportsOperation(ctx, "GetApp"), "an operation outside the table is served")

	embeddedAdapter := NewQuicBaaSIAMAdapter(iamtransport.State(wrapped, true))
	remote := NewQuicBaaSIAMAdapter(iamtransport.State(wrapped, false))
	for op, dispatched := range embeddedDispatches {
		assert.Equal(t, dispatched, embeddedAdapter.supportsOperation(ctx, op), "embedded %s", op)
		assert.True(t, remote.supportsOperation(ctx, op),
			"a remote IAM service is offered %s until it refuses it", op)
	}

	assert.Equal(t, embeddedDispatches[opRotateAppSecret], NewQuicBaaSIAMAdapter(client).supportsOperation(ctx, opRotateAppSecret),
		"the SDK client's own embedded transport is recognised at construction")
}

// TestSupportsOperation_RemoteLearnsRefusal: a production remote IAM
// backend can enable the five gated operations: each is offered until the
// service answers it as an unknown method, and from then on it is reported
// unsupported. Any other failure leaves the operation offered.
func TestSupportsOperation_RemoteLearnsRefusal(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	// The wrapped client answers every gated method as unimplemented, as
	// a remote service that lacks them would (the pinned embedded
	// transport itself dispatches all five).
	remote := NewQuicBaaSIAMAdapter(iamtransport.State(&gatedRefusingClient{Client: client}, false))
	app, err := client.App().Register(ctx, supportTenant, &iamsdk.RegisterAppRequest{Name: "remote-learns", Type: iamsdk.ApplicationTypeService, GrantTypes: []iamsdk.GrantType{iamsdk.ParseGrantType("client_credentials")}})
	require.NoError(t, err)
	calls := map[string]func() error{
		opValidatePolicy: func() error {
			_, err := remote.ValidatePolicy(ctx, supportTenant, "spec:\n  rules:\n    - name: ok\n      actions: [read]\n")
			return err
		},
		opUpdateApp: func() error {
			_, err := remote.UpdateApp(ctx, supportTenant, app.ClientID, &iamsdk.UpdateAppRequest{})
			return err
		},
		opRotateAppSecret: func() error {
			_, err := remote.RotateAppSecret(ctx, supportTenant, app.ClientID)
			return err
		},
	}
	for op, call := range calls {
		require.True(t, remote.supportsOperation(ctx, op), "%s offered before any refusal", op)
		require.Error(t, call(), op)
		assert.False(t, remote.supportsOperation(ctx, op), "%s reported unsupported once refused", op)
	}

	other := NewQuicBaaSIAMAdapter(iamtransport.State(&createCapturingClient{Client: client}, false))
	other.noteUnsupported(opTestPolicy, errors.New("backend unavailable"))
	assert.True(t, other.supportsOperation(ctx, opTestPolicy), "a failure other than an unknown method keeps the operation offered")
	other.noteUnsupported(opTestPolicy, status.Error(codes.Unimplemented, "no"))
	assert.False(t, other.supportsOperation(ctx, opTestPolicy))
}

// TestSupportsOperation_ConcurrentReadKeepsRefusal: capability reads racing
// a confirmed refusal never bring the operation back: only refusals are
// cached, so no read can store an affirmative answer over one.
func TestSupportsOperation_ConcurrentReadKeepsRefusal(t *testing.T) {
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		remote := NewQuicBaaSIAMAdapter(iamtransport.State(&createCapturingClient{}, false))
		var wg sync.WaitGroup
		for j := 0; j < 8; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				remote.supportsOperation(ctx, opUpdatePolicy)
			}()
		}
		remote.noteUnsupported(opUpdatePolicy, status.Error(codes.Unimplemented, "no"))
		wg.Wait()
		require.False(t, remote.supportsOperation(ctx, opUpdatePolicy), "a refusal stays after concurrent reads")
	}
}

// Finding 4: the flat alias routes carry the same capability gate as the
// tenant-explicit routes. The pinned embedded backend serves all five
// operations, so none is reported unimplemented; a backend that refuses
// them has every flat and tenant route reported unimplemented.
func TestRouter_GatesFlatAndTenantRoutes(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	routes := []string{
		"POST /policies/validate",
		"PUT /policies/{id}",
		"PUT /apps/{id}",
		"POST /apps/{id}/rotate",
		"POST /policies/test",
		"POST /tenants/{tenant}/policies/test",
		"POST /tenants/{tenant}/policies/validate",
		"PUT /tenants/{tenant}/policies/{id}",
		"PUT /tenants/{tenant}/apps/{id}",
		"POST /tenants/{tenant}/apps/{id}/rotate",
	}
	groupRoutes := []string{
		"POST /groups",
		"GET /groups",
		"GET /groups/{id}",
		"PUT /groups/{id}",
		"DELETE /groups/{id}",
		"POST /groups/{id}/members/{user}",
		"DELETE /groups/{id}/members/{user}",
	}
	want := func(unimplemented bool) map[string]bool {
		m := make(map[string]bool, len(routes))
		for _, r := range routes {
			m[r] = unimplemented
		}
		// The pinned IAM SDK has no groups: the flat group routes are
		// unimplemented whatever the backend serves.
		for _, r := range groupRoutes {
			m[r] = true
		}
		return m
	}
	assert.Equal(t, want(false), capabilityGates(t, NewQuicBaaSIAMAdapter(client)))

	refused := NewQuicBaaSIAMAdapter(iamtransport.State(&gatedRefusingClient{Client: client}, false))
	for op := range backendMethods {
		refused.noteUnsupported(op, gatedRefusal(op))
		require.False(t, refused.supportsOperation(ctx, op), op)
	}
	assert.Equal(t, want(true), capabilityGates(t, refused))
}

// The capabilities gate on a route follows the client's support.
type fixedSupport map[string]bool

func (f fixedSupport) supportsOperation(_ context.Context, op string) bool { return f[op] }

func TestBackendOp_CapabilityFollowsSupport(t *testing.T) {
	t.Parallel()
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h := &backendOperation{Handler: noop, op: opUpdateApp, support: fixedSupport{opUpdateApp: false}}
	assert.True(t, h.CapabilityUnimplemented(context.Background()))
	h = &backendOperation{Handler: noop, op: opUpdateApp, support: fixedSupport{opUpdateApp: true}}
	assert.False(t, h.CapabilityUnimplemented(context.Background()))
}

// hangingSupport answers only after release closes, ignoring its context
// when ignoreCtx is set; it records whether the check saw a deadline.
type hangingSupport struct {
	release     chan struct{}
	ignoreCtx   bool
	sawDeadline chan bool
}

func (h hangingSupport) supportsOperation(ctx context.Context, _ string) bool {
	_, ok := ctx.Deadline()
	h.sawDeadline <- ok
	if h.ignoreCtx {
		<-h.release
		return true
	}
	select {
	case <-h.release:
		return true
	case <-ctx.Done():
		return false
	}
}

// A backend that does not answer the capability check in time is reported
// as not serving the operation, whether or not its client honours the
// check's context, and the check never waits past its timeout.
func TestBackendOp_CapabilityCheckTimesOut(t *testing.T) {
	t.Parallel()
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	for _, ignoreCtx := range []bool{false, true} {
		support := hangingSupport{release: make(chan struct{}), ignoreCtx: ignoreCtx, sawDeadline: make(chan bool, 1)}
		h := &backendOperation{Handler: noop, op: opUpdateApp, support: support, timeout: 20 * time.Millisecond}
		start := time.Now()
		assert.True(t, h.CapabilityUnimplemented(context.Background()), "ignoreCtx=%v: a check that times out disables the route", ignoreCtx)
		assert.Less(t, time.Since(start), 2*time.Second, "ignoreCtx=%v: the check is bounded by its timeout", ignoreCtx)
		assert.True(t, <-support.sawDeadline, "ignoreCtx=%v: the check carries a deadline", ignoreCtx)
		close(support.release)
	}
}

// decoratorTransport wraps another transport (as a tracing or retry
// decorator would) without changing what it dispatches.
type decoratorTransport struct{ transport.Transport }

// Finding 5: an SDK client over a decorator around the embedded transport
// is not a full IAM service: the adapter cannot place it, so all five
// backend-dependent operations are reported unsupported.
func TestSupportsOperation_DecoratedEmbeddedTransportIsUnknown(t *testing.T) {
	ctx := context.Background()
	_, f := embeddedIAM(t)
	client := iamsdk.NewClient(decoratorTransport{Transport: f.SDK().Transport()})
	adapter := NewQuicBaaSIAMAdapter(client)
	assert.Equal(t, transportUnknown, adapter.transport)
	for _, op := range []string{opValidatePolicy, opUpdatePolicy, opUpdateApp, opRotateAppSecret, opTestPolicy} {
		assert.False(t, adapter.supportsOperation(ctx, op), "a decorated embedded transport does not advertise %s", op)
	}
}

// blockingSupportClient is an IAM client whose capability check never
// answers; it counts the checks started per operation.
type blockingSupportClient struct {
	IAMClient
	mu      sync.Mutex
	started map[string]int
	block   chan struct{}
}

func (c *blockingSupportClient) supportsOperation(_ context.Context, op string) bool {
	c.mu.Lock()
	c.started[op]++
	c.mu.Unlock()
	<-c.block
	return true
}

// Finding 4: a check that never answers is started once per operation,
// however many capabilities reads come in over the flat and the
// tenant-scoped alias routes; every read returns within its deadline.
func TestRouter_CapabilityCheckSharedAcrossAliases(t *testing.T) {
	client, _ := embeddedIAM(t)
	support := &blockingSupportClient{IAMClient: NewQuicBaaSIAMAdapter(client), started: map[string]int{}, block: make(chan struct{})}
	defer close(support.block)
	r := &IAMRouter{handlers: NewIAMHandlers(nil, support, &mockPEPClient{}, nil), authz: passAuthz()}
	router := mux.NewRouter()
	r.registerFlatRoutes(router)
	r.registerPolicyRoutes(router)
	r.registerAppRoutes(router)
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		start := time.Now()
		gated := 0
		require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			if gate, ok := route.GetHandler().(interface {
				CapabilityUnimplemented(context.Context) bool
			}); ok {
				gated++
				assert.True(t, gate.CapabilityUnimplemented(ctx), "an unanswered check disables the route")
			}
			return nil
		}))
		cancel()
		assert.Equal(t, 17, gated, "ten policy and app routes, seven flat group routes")
		assert.Less(t, time.Since(start), time.Second, "one read returns within its deadline")
	}
	support.mu.Lock()
	defer support.mu.Unlock()
	assert.Equal(t, map[string]int{opValidatePolicy: 1, opUpdatePolicy: 1, opUpdateApp: 1, opRotateAppSecret: 1, opTestPolicy: 1, opGroups: 1}, support.started)
}

// Finding 2: a rule effect is allow or deny in any case; anything else
// written is refused rather than read as allow. (A rule with no effect
// keeps its documented allow default; see TestCov964ParsePolicyRulesFromYAML.)
func TestCreatePolicy_EffectIsStrict(t *testing.T) {
	ctx := context.Background()
	client, _ := embeddedIAM(t)
	capture := &createCapturingClient{Client: client}
	adapter := NewQuicBaaSIAMAdapter(capture)
	spec := func(effect string) string {
		return "spec:\n  rules:\n    - name: r\n      effect: " + effect + "\n      actions: [\"read\"]\n      resources: [\"*\"]\n"
	}
	for i, tc := range []struct {
		effect string
		want   iamsdk.Effect
	}{
		{"Deny", iamsdk.EffectDeny},
		{"DENY", iamsdk.EffectDeny},
		{"deny", iamsdk.EffectDeny},
		{"Allow", iamsdk.EffectAllow},
		{"allow", iamsdk.EffectAllow},
	} {
		name := "effect-" + strings.ToLower(tc.effect) + "-" + string(rune('a'+i))
		_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{Name: name, SpecYAML: spec(tc.effect)})
		require.NoError(t, err, tc.effect)
		_, err = client.Policy().Get(ctx, supportTenant, name)
		require.NoError(t, err, "the policy is stored (%s)", tc.effect)
		sent := capture.last()
		require.NotNil(t, sent, tc.effect)
		require.Len(t, sent.Rules, 1, tc.effect)
		assert.Equal(t, tc.want, sent.Rules[0].Effect, tc.effect)
	}
	for _, bad := range []string{"dney", "permit", "\"allow \"", "denied"} {
		capture.reset()
		_, err := adapter.CreatePolicy(ctx, supportTenant, &CreatePolicyRequest{Name: "effect-bad", SpecYAML: spec(bad)})
		var invalid ErrInvalidPolicySpec
		require.ErrorAs(t, err, &invalid, bad)
		assert.Nil(t, capture.last(), "a refused policy never reaches IAM (%s)", bad)
		_, err = client.Policy().Get(ctx, supportTenant, "effect-bad")
		assert.Error(t, err, "a refused policy is not stored (%s)", bad)
	}
}

// createCapturingClient is the real embedded IAM client with the last
// policy create request kept before it is passed on.
type createCapturingClient struct {
	iamsdk.Client
	mu   sync.Mutex
	sent *iamsdk.CreatePolicyRequest
}

func (c *createCapturingClient) Policy() iamsdk.PolicyClient {
	return capturingPolicies{PolicyClient: c.Client.Policy(), c: c}
}

func (c *createCapturingClient) last() *iamsdk.CreatePolicyRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sent
}

func (c *createCapturingClient) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = nil
}

type capturingPolicies struct {
	iamsdk.PolicyClient
	c *createCapturingClient
}

func (p capturingPolicies) Create(ctx context.Context, tenantID string, req *iamsdk.CreatePolicyRequest) (*iamsdk.Policy, error) {
	p.c.mu.Lock()
	p.c.sent = req
	p.c.mu.Unlock()
	return p.PolicyClient.Create(ctx, tenantID, req)
}

// gatedRefusingClient is the real embedded IAM client with every gated
// operation (backendMethods) answered as unimplemented, as a remote IAM
// service without those methods answers them.
type gatedRefusingClient struct {
	iamsdk.Client
}

func (c *gatedRefusingClient) Policy() iamsdk.PolicyClient {
	return refusingPolicies{PolicyClient: c.Client.Policy()}
}

func (c *gatedRefusingClient) App() iamsdk.AppClient {
	return refusingApps{AppClient: c.Client.App()}
}

func gatedRefusal(method string) error {
	return status.Error(codes.Unimplemented, "unknown method "+method)
}

type refusingPolicies struct {
	iamsdk.PolicyClient
}

func (refusingPolicies) Update(context.Context, string, string, *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	return nil, gatedRefusal("quicbaas.IAM.Policy/Update")
}

func (refusingPolicies) Validate(context.Context, string, *iamsdk.Policy) (*iamsdk.ValidationResult, error) {
	return nil, gatedRefusal("quicbaas.IAM.Policy/Validate")
}

func (refusingPolicies) Test(context.Context, string, *iamsdk.TestPolicyRequest) (*iamsdk.TestPolicyResponse, error) {
	return nil, gatedRefusal("quicbaas.IAM.Policy/Test")
}

type refusingApps struct {
	iamsdk.AppClient
}

func (refusingApps) Update(context.Context, string, string, *iamsdk.UpdateAppRequest) (*iamsdk.Application, error) {
	return nil, gatedRefusal("quicbaas.IAM.App/Update")
}

func (refusingApps) RotateSecret(context.Context, string, string) (*iamsdk.RotateSecretResponse, error) {
	return nil, gatedRefusal("quicbaas.IAM.App/RotateSecret")
}
