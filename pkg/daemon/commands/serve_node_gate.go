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

package commands

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"sync"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	apidaemon "github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// This file is the gate of a built-in node that is sealed with a passphrase.
// It serves /healthz, /init and /unseal before the node is built, because the
// node needs the operator's secret to start. Remote transports stay unbound.

// ErrNodeGate is a refusal of the node gate. Its text never carries the
// operator's secret.
type ErrNodeGate struct {
	Reason string
	code   codes.Code
}

// Error returns the reason of the refusal.
func (e *ErrNodeGate) Error() string { return e.Reason }

// GRPCStatus gives the refusal its code, which the HTTP handlers map.
func (e *ErrNodeGate) GRPCStatus() *status.Status { return status.New(e.code, e.Reason) }

var (
	errNodeGateClosed = &ErrNodeGate{code: codes.Unavailable,
		Reason: "the daemon is ending"}
	errNodeAskedAgain = &ErrNodeGate{code: codes.Unavailable,
		Reason: "the daemon started over; send the same request again"}
	errNodeSecretRefused = &ErrNodeGate{code: codes.PermissionDenied,
		Reason: "the node does not open with this secret; it opens with the secret of its first start"}
	errNodeStartFailed = &ErrNodeGate{code: codes.Internal,
		Reason: "the node did not start; the daemon's log says why"}
	errNodeInitBusy = &ErrNodeGate{code: codes.AlreadyExists,
		Reason: "another init request is running"}
	errNodeAlreadySetUp = &ErrNodeGate{code: codes.AlreadyExists,
		Reason: "the node was initialized by an earlier start, which issued the admin bundle"}
)

// nodeSecret is one secret on its way from a request to the node.
type nodeSecret struct {
	secret  *secure.Secret
	mac     [sha256.Size]byte
	started chan error
}

// nodeOpening is one round of asking for the secret until the node opens.
type nodeOpening struct {
	// opened is closed when the node is open; mac then identifies the
	// secret that opened it.
	opened chan struct{}
	mac    [sha256.Size]byte
	// again is closed when the daemon started over and asks anew.
	again chan struct{}
}

func newNodeOpening() *nodeOpening {
	return &nodeOpening{opened: make(chan struct{}), again: make(chan struct{})}
}

func (o *nodeOpening) isOpen() bool {
	select {
	case <-o.opened:
		return true
	default:
		return false
	}
}

// nodeGate implements app.NodeGate. At a first start the operator's /init
// carries the secret: the request stays open while the node is built, then
// runs the bootstrap ceremony and is answered with the admin bundle. At a
// later start /unseal carries it.
//
// The app calls Secret and Started one after the other; the request handlers
// run beside them.
type nodeGate struct {
	ctx    context.Context
	logger *logging.Logger
	cfg    barrierGateConfig
	// macKey is random and lives as long as the process: it lets a retry be
	// compared with the secret that sealed the node without keeping it.
	macKey []byte

	asked     chan *nodeSecret
	closed    chan struct{}
	closeOnce sync.Once
	initBusy  sync.Mutex

	// issuer runs the ceremony; it is set before issuerReady is closed.
	issuer      rest.BarrierInitService
	complete    func() error
	issuerReady chan struct{}
	initialized chan error

	mu      sync.Mutex
	srv     *apidaemon.InitOnlyServer
	setUp   bool
	opening *nodeOpening
	current *nodeSecret
}

var _ app.NodeGate = (*nodeGate)(nil)

// newNodeGate returns a gate that binds no listener before the app asks for a
// secret. ctx ends the wait for the operator.
func newNodeGate(ctx context.Context, logger *logging.Logger, cfg barrierGateConfig) *nodeGate {
	return &nodeGate{
		ctx:         ctx,
		logger:      logger,
		cfg:         cfg,
		macKey:      []byte(rand.Text()),
		asked:       make(chan *nodeSecret),
		closed:      make(chan struct{}),
		issuerReady: make(chan struct{}),
		initialized: make(chan error, 1),
		opening:     newNodeOpening(),
	}
}

// Secret waits for the operator's secret: /unseal carries it when the node
// was set up by an earlier start, /init otherwise.
func (g *nodeGate) Secret(setUp bool) (*secure.Secret, error) {
	g.mu.Lock()
	if g.opening.isOpen() {
		close(g.opening.again)
		g.opening = newNodeOpening()
	}
	g.setUp = setUp
	err := g.listen()
	g.mu.Unlock()
	if err != nil {
		return nil, err
	}
	route := "/init"
	if setUp {
		route = "/unseal"
	}
	g.logger.Info("waiting for the operator's secret before the node is built", "route", route)
	select {
	case r := <-g.asked:
		g.mu.Lock()
		g.current = r
		g.mu.Unlock()
		return r.secret, nil
	case <-g.ctx.Done():
		return nil, g.ctx.Err()
	case <-g.closed:
		return nil, errNodeGateClosed
	}
}

// listen binds the gate's listeners unless they are bound. The caller holds
// g.mu.
func (g *nodeGate) listen() error {
	if g.srv != nil {
		return nil
	}
	srv, err := apidaemon.NewInitOnlyServer(apidaemon.InitOnlyConfig{
		SocketPath:     g.cfg.socketPath,
		HTTPListenAddr: g.cfg.httpAddr,
		State:          nodeGateState{g},
		Init:           nodeGateInit{g},
		Unseal:         nodeGateUnseal{g},
		Logger:         g.logger,
	})
	if err != nil {
		return err
	}
	if err := srv.Start(g.ctx); err != nil {
		return err
	}
	g.srv = srv
	return nil
}

// Started answers the request that carried the last secret when the node
// failed to start or when it was unsealed. An /init stays open: finish runs
// its ceremony once the app is complete.
func (g *nodeGate) Started(err error) {
	g.mu.Lock()
	r, setUp := g.current, g.setUp
	g.current = nil
	if r != nil && err == nil {
		g.opening.mac = r.mac
		close(g.opening.opened)
	}
	g.mu.Unlock()
	if r == nil {
		return
	}
	switch {
	case err == nil:
		r.started <- nil
	case quicbaas.IsSealRefused(err):
		r.started <- errNodeSecretRefused
	default:
		r.started <- errNodeStartFailed
	}
	if err == nil && setUp {
		g.stop()
	}
}

// finish runs the ceremony of a first start: it hands issuer to the waiting
// /init and returns when an /init has succeeded and complete has recorded it.
// It returns at once when the gate waits for no /init. A nil issuer says that
// an earlier start ran the ceremony and ended before it was recorded.
func (g *nodeGate) finish(ctx context.Context, issuer rest.BarrierInitService, complete func() error) error {
	if !g.waiting() {
		return nil
	}
	defer g.stop()
	g.issuer, g.complete = issuer, complete
	close(g.issuerReady)
	if issuer == nil {
		g.logger.Warn("the node was initialized by an earlier start; no admin bundle is issued again")
		return complete()
	}
	select {
	case err := <-g.initialized:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-g.closed:
		return errNodeGateClosed
	}
}

// waiting reports whether the gate is serving, which after the app is complete
// means that an /init waits for its ceremony.
func (g *nodeGate) waiting() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.srv != nil
}

// close answers every waiting request with a refusal and stops the listeners.
func (g *nodeGate) close() {
	g.closeOnce.Do(func() { close(g.closed) })
	g.stop()
}

// stop lets the running requests end and releases the listeners.
func (g *nodeGate) stop() {
	g.mu.Lock()
	srv := g.srv
	g.srv = nil
	g.mu.Unlock()
	if srv == nil {
		return
	}
	if err := srv.Stop(context.WithoutCancel(g.ctx)); err != nil {
		g.logger.Warn("node gate shutdown returned error", "error", err.Error())
	}
}

// open hands secret to the node and waits until the node is open with it.
func (g *nodeGate) open(ctx context.Context, secret string) (*nodeOpening, error) {
	r := &nodeSecret{started: make(chan error, 1)}
	mac := hmac.New(sha256.New, g.macKey)
	mac.Write([]byte(secret))
	mac.Sum(r.mac[:0])
	var err error
	if r.secret, err = secure.NewSecret([]byte(secret)); err != nil {
		return nil, err
	}
	g.mu.Lock()
	opening := g.opening
	g.mu.Unlock()

	// An open node needs no secret: a retry only proves that it knows it.
	if !opening.isOpen() {
		select {
		case g.asked <- r:
			return opening, g.awaitStart(ctx, r)
		case <-opening.opened:
		case <-ctx.Done():
			r.secret.Destroy()
			return nil, ctx.Err()
		case <-g.closed:
			r.secret.Destroy()
			return nil, errNodeGateClosed
		}
	}
	r.secret.Destroy()
	if !hmac.Equal(opening.mac[:], r.mac[:]) {
		return nil, errNodeSecretRefused
	}
	return opening, nil
}

// awaitStart waits for the outcome of the start that took r.
func (g *nodeGate) awaitStart(ctx context.Context, r *nodeSecret) error {
	select {
	case err := <-r.started:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-g.closed:
	}
	// The outcome says more than the end of the gate.
	select {
	case err := <-r.started:
		return err
	default:
		return errNodeGateClosed
	}
}

// nodeGateState reports the state of a node that is not built yet.
type nodeGateState struct{ gate *nodeGate }

// State implements rest.PlatformStateProvider.
func (s nodeGateState) State(context.Context) (rest.PlatformState, error) {
	s.gate.mu.Lock()
	defer s.gate.mu.Unlock()
	if s.gate.setUp {
		return rest.PlatformStateSealed, nil
	}
	return rest.PlatformStateUninitialized, nil
}

// nodeGateInit serves /init at a first start.
type nodeGateInit struct{ gate *nodeGate }

// Initialize opens the node with the user PIN and then runs the ceremony. A
// request the ceremony would refuse is refused before the node is sealed with
// its PIN.
func (i nodeGateInit) Initialize(ctx context.Context, req *rest.BarrierInitRequest) (*rest.BarrierInitResponse, error) {
	g := i.gate
	if _, err := planBarrierInit(barrier.SealStrategyPassphrase, req); err != nil {
		return nil, err
	}
	if !g.initBusy.TryLock() {
		return nil, errNodeInitBusy
	}
	defer g.initBusy.Unlock()

	opening, err := g.open(ctx, req.UserPIN)
	if err != nil {
		return nil, err
	}
	select {
	case <-g.issuerReady:
	case <-opening.again:
		return nil, errNodeAskedAgain
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-g.closed:
		return nil, errNodeGateClosed
	}
	if g.issuer == nil {
		return nil, errNodeAlreadySetUp
	}
	// The bundle is issued once: a caller that left while the issuer became
	// ready does not use it up.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := g.issuer.Initialize(ctx, req)
	if err != nil {
		return nil, err
	}
	// The bundle is issued once, so the operator gets it even when the
	// record fails; the daemon then ends with that error.
	select {
	case g.initialized <- g.complete():
	default:
	}
	return resp, nil
}

// nodeGateUnseal serves /unseal at a later start.
type nodeGateUnseal struct{ gate *nodeGate }

// Unseal opens the node with the operator's secret. The built-in node has no
// split key, so a share is not accepted.
func (u nodeGateUnseal) Unseal(ctx context.Context, req *rest.BarrierUnsealRequest) (*rest.BarrierUnsealResponse, error) {
	if req == nil || req.Secret == "" {
		return nil, rest.ErrMissingRequiredField{Field: "secret"}
	}
	if _, err := u.gate.open(ctx, req.Secret); err != nil {
		return nil, err
	}
	return &rest.BarrierUnsealResponse{State: rest.PlatformStateUnsealed}, nil
}

// builtInSealStrategy returns the strategy the built-in node was resolved to,
// or "" when the datastore node is another process.
func builtInSealStrategy(a *app.App) string {
	if a.QuicBaaSConfig == nil || a.QuicBaaSConfig.Transport != quicbaas.TransportEmbedded {
		return ""
	}
	return a.QuicBaaSConfig.BarrierSealStrategy
}

// finishNodeGate ends the gate of the app's built-in node, if the app has one.
func finishNodeGate(ctx context.Context, a *app.App, issuer *barrierInitService) error {
	gate, ok := a.NodeGate.(*nodeGate)
	if !ok || !gate.waiting() {
		return nil
	}
	complete := func() error { return quicbaas.CompleteSealRecord(a.QuicBaaSConfig.DataDir) }
	if issuer == nil {
		return ErrBarrierGateRequiresSDK{}
	}
	info, err := issuer.backend.Status(ctx)
	if err != nil {
		return err
	}
	if info.State == apidaemon.CeremonyStateInProgress || info.State == apidaemon.CeremonyStateComplete {
		return gate.finish(ctx, nil, complete)
	}
	return gate.finish(ctx, issuer, complete)
}
