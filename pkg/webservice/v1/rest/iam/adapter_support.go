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
)

// IAM operations whose support depends on the IAM backend: the pinned
// embedded transport does not dispatch them, a full IAM service does.
const (
	OpValidatePolicy  = "ValidatePolicy"
	OpUpdatePolicy    = "UpdatePolicy"
	OpUpdateApp       = "UpdateApp"
	OpRotateAppSecret = "RotateAppSecret"
	OpTestPolicy      = "TestPolicy"
)

// OpGroups is every IAM group operation. The go-quicbaas v0.16.2 IAM SDK
// has no group client, so the adapter serves none of them on any transport
// (ErrGroupsUnsupported) and the capabilities report the group routes
// disabled instead of offering controls that fail when submitted.
const OpGroups = "Groups"

// OperationSupport is implemented by an IAM client that can tell whether
// its backend serves an operation. The router reports an operation its
// client does not serve as disabled ("unimplemented") in the capabilities.
type OperationSupport interface {
	SupportsOperation(ctx context.Context, op string) bool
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
	OpValidatePolicy:  {service: "quicbaas.IAM.Policy", method: "Validate"},
	OpUpdatePolicy:    {service: "quicbaas.IAM.Policy", method: "Update"},
	OpUpdateApp:       {service: "quicbaas.IAM.App", method: "Update"},
	OpRotateAppSecret: {service: "quicbaas.IAM.App", method: "RotateSecret"},
	OpTestPolicy:      {service: "quicbaas.IAM.Policy", method: "Test"},
}

// embeddedDispatches is the part of the pinned embedded transport's method
// table that covers backendMethods: true for a method it dispatches. The
// pinned go-quicbaas v0.16.2 embedded transport dispatches all five;
// TestSupportsOperation_EmbeddedTableMatchesTransport checks this table
// against the real transport so an SDK bump cannot leave it stale.
var embeddedDispatches = map[string]bool{
	OpValidatePolicy:  true,
	OpUpdatePolicy:    true,
	OpUpdateApp:       true,
	OpRotateAppSecret: true,
	OpTestPolicy:      true,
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

// AdapterOption configures a QuicBaaSIAMAdapter.
type AdapterOption func(*QuicBaaSIAMAdapter)

// WithEmbeddedTransport states the client's transport explicitly: true for
// the pinned in-process embedded transport, false for a remote IAM service
// (whose backend-dependent operations are served until the service answers
// one as an unknown method: the pinned SDK cannot tell which it serves).
// A caller that wraps the SDK client passes it, because the adapter can
// only read the transport of the SDK's own client.
func WithEmbeddedTransport(embedded bool) AdapterOption {
	return func(a *QuicBaaSIAMAdapter) {
		if embedded {
			a.transport = transportEmbedded
		} else {
			a.transport = transportRemote
		}
	}
}

// detectTransport places the IAM SDK's own client by the dynamic type of
// its transport field; it calls nothing. Only the pinned embedded
// transport itself is recognised: any other transport (a decorator around
// the embedded one, a remote client) and any other client (a wrapper, a
// mock) is transportUnknown, and its backend-dependent operations are
// reported unsupported.
func detectTransport(client iamsdk.Client) transportSupport {
	if client == nil {
		return transportUnknown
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

// SupportsOperation reports whether the IAM backend dispatches op. It
// never issues the operation, or any other IAM call that could change
// state: the answer comes from the transport the adapter was constructed
// with (WithEmbeddedTransport, or the pinned embedded transport read from
// the SDK client) and that transport's method table. A remote IAM service
// (WithEmbeddedTransport(false)) does not tell which methods it serves
// through the pinned SDK, so its operations are served until a call answers
// one as an unknown method (noteUnsupported); any other transport's are not
// advertised. Without an affirmative answer the operation is reported
// unsupported; a client the adapter cannot place is not cached and is
// asked again next time. OpGroups is never served (the pinned IAM SDK has
// no groups); any other operation outside backendMethods is served.
func (a *QuicBaaSIAMAdapter) SupportsOperation(ctx context.Context, op string) bool {
	if op == OpGroups {
		return false
	}
	if cached, ok := a.support.Load(op); ok {
		return cached.(bool)
	}
	if _, ok := backendMethods[op]; !ok {
		return true
	}
	var supported bool
	switch {
	case a.client == nil:
		return false
	case a.transport == transportEmbedded:
		supported = embeddedDispatches[op]
	case a.transport == transportRemote:
		// No method inventory: served until the service refuses it.
		supported = true
	default:
		return false
	}
	a.support.Store(op, supported)
	return supported
}

// backendOperation is a route handler whose operation the IAM backend may
// not serve. The capabilities endpoint asks CapabilityUnimplemented and
// reports the route disabled when it answers true.
// noteUnsupported records op as unsupported when err says the backend does
// not route the method, read as the adapter reads it for the 501 reply
// (upstreamUnimplemented): the capabilities then report op disabled
// instead of offering a control that fails again when submitted.
func (a *QuicBaaSIAMAdapter) noteUnsupported(op string, err error) {
	if isUnknownMethod(err) || status.Code(upstreamUnimplemented(op, err)) == codes.Unimplemented {
		a.support.Store(op, false)
	}
}

type backendOperation struct {
	http.Handler
	op      string
	support OperationSupport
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
// SupportsOperation call runs at a time for it, whichever alias route or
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
func (c *opCheck) start(support OperationSupport, op string, timeout time.Duration) *checkRun {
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
		supported := support.SupportsOperation(checkCtx, op)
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
// support for op. A client that cannot tell (no OperationSupport, such as a
// decorator exposing only IAMClient) gives no affirmative answer, so the
// route is reported unsupported. Every alias route of op shares the
// router's check state for op.
func (r *IAMRouter) backendOp(op string, h http.Handler) http.Handler {
	support, ok := r.handlers.iamClient.(OperationSupport)
	if !ok {
		support = unknownSupport{}
	}
	return &backendOperation{Handler: h, op: op, support: support, check: r.checks.get(op)}
}

// unknownSupport is the support of a client without capability discovery:
// no backend-dependent operation is affirmed.
type unknownSupport struct{}

func (unknownSupport) SupportsOperation(context.Context, string) bool { return false }
