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
	"net/http"
	"reflect"
	"sync"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/internal/iamtransport"
)

// IAM operations whose support depends on the IAM backend: the pinned
// embedded transport does not dispatch them, a full IAM service does.
const (
	opValidatePolicy  = "ValidatePolicy"
	opUpdatePolicy    = "UpdatePolicy"
	opUpdateApp       = "UpdateApp"
	opRotateAppSecret = "RotateAppSecret"
	opTestPolicy      = "TestPolicy"
)

// opGroups is every IAM group operation. The go-quicbaas v0.16.2 IAM SDK
// has no group client, so the adapter serves none of them on any transport
// (ErrGroupsNotSupported) and the capabilities report the group routes
// disabled instead of offering controls that fail when submitted.
const opGroups = "Groups"

// operationSupport is implemented by an IAM client that can tell whether
// its backend serves an operation. The router reports an operation its
// client does not serve as disabled ("unimplemented") in the capabilities.
// It is unexported: the capability report is the console's, not a contract
// a Go integrator implements.
type operationSupport interface {
	supportsOperation(ctx context.Context, op string) bool
}

// backendMethod is the SDK transport's service and method for an
// operation.
type backendMethod struct {
	service string
	method  string
}

// backendMethods maps each backend-dependent operation to the transport
// method the IAM SDK sends it as.
var backendMethods = map[string]backendMethod{
	opValidatePolicy:  {service: "quicbaas.IAM.Policy", method: "Validate"},
	opUpdatePolicy:    {service: "quicbaas.IAM.Policy", method: "Update"},
	opUpdateApp:       {service: "quicbaas.IAM.App", method: "Update"},
	opRotateAppSecret: {service: "quicbaas.IAM.App", method: "RotateSecret"},
	opTestPolicy:      {service: "quicbaas.IAM.Policy", method: "Test"},
}

// embeddedDispatches is the part of the pinned embedded transport's method
// table that covers backendMethods: true for a method it dispatches. The
// pinned go-quicbaas v0.16.2 embedded transport dispatches all five;
// TestSupportsOperation_EmbeddedTableMatchesTransport checks this table
// against the real transport so an SDK bump cannot leave it stale.
var embeddedDispatches = map[string]bool{
	opValidatePolicy:  true,
	opUpdatePolicy:    true,
	opUpdateApp:       true,
	opRotateAppSecret: true,
	opTestPolicy:      true,
}

// embeddedTransportType is the type of the SDK's in-process transport.
var embeddedTransportType = reflect.TypeOf((*embedded.Transport)(nil))

// transportSupport is what an adapter knows of its client's transport.
type transportSupport int

const (
	// transportUnknown: the client could not be placed; backend-dependent
	// operations are reported unsupported.
	transportUnknown transportSupport = iota
	// transportEmbedded: the pinned in-process transport (embeddedDispatches).
	transportEmbedded
	// transportRemote: a remote IAM service. The pinned IAM SDK has no
	// method discovery, so the backend-dependent operations are served,
	// as main served them before they were gated, until the service
	// answers one of them as an unknown or unimplemented method; from
	// then on that operation is reported unsupported (noteUnsupported).
	// Discovery belongs in the upstream SDK; the platform defines no
	// inventory contract of its own.
	transportRemote
)

// detectTransport places the IAM client by the daemon's statement
// (iamtransport.State) or else by the dynamic type of the SDK's own
// client's transport field; it calls nothing. Without a statement only the
// pinned embedded transport itself is recognised: any other transport (a
// decorator around the embedded one, a remote client) and any other client
// (a wrapper, a mock) is transportUnknown, and its backend-dependent
// operations are reported unsupported.
func detectTransport(client iamsdk.Client) transportSupport {
	if client == nil {
		return transportUnknown
	}
	if stated, ok := client.(iamtransport.Client); ok {
		if stated.Embedded {
			return transportEmbedded
		}
		return transportRemote
	}
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return transportUnknown
	}
	field := v.Elem().FieldByName("transport")
	if !field.IsValid() || field.Kind() != reflect.Interface || field.IsNil() {
		return transportUnknown
	}
	if field.Elem().Type() == embeddedTransportType {
		return transportEmbedded
	}
	return transportUnknown
}

// supportsOperation reports whether the IAM backend dispatches op. It
// never issues the operation, or any other IAM call that could change
// state: the answer comes from the transport the adapter was constructed
// with (stated by iamtransport.State, or the pinned embedded transport read
// from the SDK client) and that transport's method table. A remote IAM
// service does not tell which methods it serves through the pinned SDK, so
// its operations are served until a call answers one as an unknown or
// unimplemented method (noteUnsupported); any other transport's are not
// advertised. Only a confirmed refusal is cached: no affirmative answer is
// stored, so a concurrent read can never overwrite a refusal. An operation
// outside backendMethods is served, except opGroups: the pinned IAM SDK has
// no groups, so no group operation is ever served.
func (a *QuicBaaSIAMAdapter) supportsOperation(_ context.Context, op string) bool {
	if op == opGroups {
		return false
	}
	if _, ok := backendMethods[op]; !ok {
		return true
	}
	if _, refused := a.refused.Load(op); refused {
		return false
	}
	switch {
	case a.client == nil:
		return false
	case a.transport == transportEmbedded:
		return embeddedDispatches[op]
	case a.transport == transportRemote:
		// No method inventory: served until the service refuses it.
		return true
	default:
		return false
	}
}

// noteUnsupported records op as unsupported, for every tenant, only when
// err is the backend's typed refusal of the method: the embedded
// transport's unknown-method error or an Unimplemented status (the SDK's
// typed code or a gRPC status). An error that merely mentions such a word
// (a policy named "unimplemented" that was not found) is no refusal and is
// not cached. The capabilities then report op disabled instead of offering
// a control that fails again when submitted.
func (a *QuicBaaSIAMAdapter) noteUnsupported(op string, err error) {
	if isUnknownMethod(err) || status.Code(err) == codes.Unimplemented {
		a.refused.Store(op, true)
	}
}

// backendOperation is a route handler whose operation the IAM backend may
// not serve. The capabilities endpoint asks CapabilityUnimplemented and
// reports the route disabled when it answers true.
type backendOperation struct {
	http.Handler
	op      string
	support operationSupport
	// check is the op's capability check state, shared by every alias
	// route of op; nil means a check of this handler's own.
	check *opCheck
	// timeout bounds the capability check; zero means
	// capabilityCheckTimeout.
	timeout time.Duration
}

// capabilityCheckTimeout bounds one capability check, so a backend that
// does not answer cannot hold the capabilities endpoint open.
const capabilityCheckTimeout = 5 * time.Second

// opCheck is the capability check state of one operation: at most one
// supportsOperation call runs at a time for it, whichever alias route or
// capabilities request asks.
type opCheck struct {
	mu sync.Mutex
	// running is the in-flight check, nil when none runs.
	running *checkRun
	// last is the answer of the last check that finished.
	last     bool
	answered bool
}

// checkRun is one in-flight check: done closes when supported is set.
type checkRun struct {
	done      chan struct{}
	supported bool
}

// opChecks holds the check state of every operation of one router.
type opChecks struct {
	mu  sync.Mutex
	ops map[string]*opCheck
}

func (c *opChecks) get(op string) *opCheck {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ops == nil {
		c.ops = map[string]*opCheck{}
	}
	check, ok := c.ops[op]
	if !ok {
		check = &opCheck{}
		c.ops[op] = check
	}
	return check
}

// CapabilityUnimplemented reports whether the backend does not serve the
// route's operation. ctx is the capabilities request's context, whose
// deadline bounds the wait. At most one check per operation runs: a call
// while one is in flight (from any alias route of the operation) waits on
// that check's answer, it never starts a second one. The check itself runs
// under its own timeout, detached from any one request: a backend that
// does not answer in time is reported as not serving the operation (the
// route is advertised disabled), and the adapter does not cache that, so a
// later capabilities request asks again once the check has ended.
func (b *backendOperation) CapabilityUnimplemented(ctx context.Context) bool {
	timeout := b.timeout
	if timeout <= 0 {
		timeout = capabilityCheckTimeout
	}
	check := b.check
	if check == nil {
		check = &opCheck{}
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	run := check.start(b.support, b.op, timeout)
	select {
	case <-run.done:
		return !run.supported
	case <-waitCtx.Done():
		return true
	}
}

// start returns the in-flight check of op, starting one when none runs.
func (c *opCheck) start(support operationSupport, op string, timeout time.Duration) *checkRun {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running != nil {
		return c.running
	}
	run := &checkRun{done: make(chan struct{})}
	c.running = run
	go func() {
		checkCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		supported := support.supportsOperation(checkCtx, op)
		c.mu.Lock()
		run.supported = supported
		c.running = nil
		c.last, c.answered = supported, true
		c.mu.Unlock()
		close(run.done)
	}()
	return run
}

// backendOp wraps h so the capabilities report follows the backend's
// support for op. A client that cannot tell (no operationSupport, such as a
// decorator exposing only IAMClient) gives no affirmative answer, so the
// route is reported unsupported. Every alias route of op shares the
// router's check state for op.
func (r *IAMRouter) backendOp(op string, h http.Handler) http.Handler {
	support, ok := r.handlers.iamClient.(operationSupport)
	if !ok {
		support = unknownSupport{}
	}
	return &backendOperation{Handler: h, op: op, support: support, check: r.checks.get(op)}
}

// unknownSupport is the support of a client without capability discovery:
// no backend-dependent operation is affirmed.
type unknownSupport struct{}

func (unknownSupport) supportsOperation(context.Context, string) bool { return false }
