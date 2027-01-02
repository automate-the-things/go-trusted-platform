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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	quicbaasserver "github.com/jeremyhahn/go-quicbaas/pkg/server"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/barrier"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// gateWait bounds each wait of these tests.
const gateWait = 30 * time.Second

// gateLog is a log sink the daemon and the test share.
type gateLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *gateLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *gateLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// gateReply is one answer of the gate. A request that got none has an err.
type gateReply struct {
	code int
	body string
	err  error
}

// gateHarness is an app with a real built-in node and its node gate.
type gateHarness struct {
	t      *testing.T
	app    *app.App
	gate   *nodeGate
	log    *gateLog
	client *http.Client
}

// newGateHarness builds an app on cfg that has no secret of its own.
func newGateHarness(t *testing.T, cfg *quicbaas.Config) *gateHarness {
	t.Helper()
	log := &gateLog{}
	logger := logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, log)
	socket := filepath.Join(t.TempDir(), "gate.sock")
	gate := newNodeGate(t.Context(), logger, barrierGateConfig{socketPath: socket, httpAddr: "127.0.0.1:0"})
	t.Cleanup(gate.close)
	a := app.NewApp()
	a.Logger, a.QuicBaaSConfig, a.NodeGate = logger, cfg, gate
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}
	return &gateHarness{t: t, app: a, gate: gate, log: log, client: client}
}

// gateConfig is the configuration of a node on dir whose secret only the gate
// can hand over.
func gateConfig(t *testing.T) *quicbaas.Config {
	t.Helper()
	cfg := quicbaas.TestConfig(t)
	cfg.SealSecret = nil
	cfg.BarrierSealStrategy = barrier.SealStrategyPassphrase
	return cfg
}

// start starts the app's node in the background.
func (h *gateHarness) start() <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := h.app.ServiceRegistry()
		done <- err
	}()
	return done
}

func (h *gateHarness) request(ctx context.Context, method, path string, body any) gateReply {
	payload, err := json.Marshal(body)
	if err != nil {
		return gateReply{err: err}
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://gate"+path, bytes.NewReader(payload))
	if err != nil {
		return gateReply{err: err}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return gateReply{err: err}
	}
	var out bytes.Buffer
	_, err = out.ReadFrom(resp.Body)
	return gateReply{code: resp.StatusCode, body: out.String(), err: errors.Join(err, resp.Body.Close())}
}

// post sends a request in the background.
func (h *gateHarness) post(ctx context.Context, path string, body any) <-chan gateReply {
	done := make(chan gateReply, 1)
	go func() { done <- h.request(ctx, http.MethodPost, path, body) }()
	return done
}

// waitServing waits until the gate answers, and returns the state it reports.
func (h *gateHarness) waitServing() rest.PlatformState {
	h.t.Helper()
	var health rest.BarrierHealthResponse
	require.Eventually(h.t, func() bool {
		reply := h.request(h.t.Context(), http.MethodGet, "/healthz", nil)
		return reply.err == nil && reply.code == http.StatusOK && json.Unmarshal([]byte(reply.body), &health) == nil
	}, gateWait, 10*time.Millisecond)
	return health.State
}

func receive[T any](t *testing.T, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(gateWait):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

// The gate asks for the secret before the node is built: until /init carries
// it, the node's data directory stays empty. The ceremony runs on the open
// node and answers the same /init. After a restart /unseal opens the node.
func TestGate_RunsBeforeTheNodeIsBuilt(t *testing.T) {
	cfg := gateConfig(t)
	pin := rand.Text()

	first := newGateHarness(t, cfg)
	started := first.start()
	assert.Equal(t, rest.PlatformStateUninitialized, first.waitServing())
	entries, err := os.ReadDir(cfg.DataDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "the node was built before the operator's secret came")
	select {
	case err := <-started:
		t.Fatalf("the app went on without a secret: %v", err)
	default:
	}
	assert.Equal(t, http.StatusConflict, first.request(t.Context(), http.MethodPost, "/unseal", &rest.BarrierUnsealRequest{Secret: pin}).code)

	initReply := first.post(t.Context(), "/init", &rest.BarrierInitRequest{SOPIN: "so", UserPIN: pin})
	require.NoError(t, receive(t, started))
	require.NotNil(t, first.app.QuicBaaSSDKClient())
	select {
	case reply := <-initReply:
		t.Fatalf("/init was answered before its ceremony: %+v", reply)
	default:
	}
	issuer, backend := issuingInitService()
	complete := func() error { return quicbaas.CompleteSealRecord(cfg.DataDir) }
	require.NoError(t, first.gate.finish(t.Context(), issuer, complete))
	reply := receive(t, initReply)
	require.NoError(t, reply.err)
	assert.Equal(t, http.StatusOK, reply.code)
	assert.Contains(t, reply.body, "ADMIN-KEY")
	assert.Equal(t, 1, backend.called)
	require.NoError(t, first.app.Close(context.Background()))

	second := newGateHarness(t, cfg)
	started = second.start()
	assert.Equal(t, rest.PlatformStateSealed, second.waitServing())
	assert.Equal(t, http.StatusConflict, second.request(t.Context(), http.MethodPost, "/init", &rest.BarrierInitRequest{UserPIN: pin}).code)
	assert.Equal(t, http.StatusBadRequest, second.request(t.Context(), http.MethodPost, "/unseal", &rest.BarrierUnsealRequest{Share: pin}).code)
	wrong := second.request(t.Context(), http.MethodPost, "/unseal", &rest.BarrierUnsealRequest{Secret: rand.Text()})
	require.NoError(t, wrong.err)
	assert.Equal(t, http.StatusForbidden, wrong.code)
	reply = second.request(t.Context(), http.MethodPost, "/unseal", &rest.BarrierUnsealRequest{Secret: pin})
	require.NoError(t, reply.err)
	assert.Equal(t, http.StatusOK, reply.code)
	assert.Contains(t, reply.body, string(rest.PlatformStateUnsealed))
	require.NoError(t, receive(t, started))
	assert.False(t, second.gate.waiting(), "the gate still listens beside the open node")
	require.NoError(t, second.app.Close(context.Background()))
}

// secretRecorder keeps the secrets the gate handed out.
type secretRecorder struct {
	*nodeGate
	secrets []*secure.Secret
}

func (r *secretRecorder) Secret(setUp bool) (*secure.Secret, error) {
	secret, err := r.nodeGate.Secret(setUp)
	r.secrets = append(r.secrets, secret)
	return secret, err
}

// The node gets the operator's secret once. Afterwards nothing holds it: the
// handed value is destroyed, the configuration has no source for it, and it
// stands in no log line and no answer.
func TestGate_SecretReachesTheNodeOnce(t *testing.T) {
	cfg := gateConfig(t)
	h := newGateHarness(t, cfg)
	recorder := &secretRecorder{nodeGate: h.gate}
	h.app.NodeGate = recorder
	pin := rand.Text()

	started := h.start()
	h.waitServing()
	initReply := h.post(t.Context(), "/init", &rest.BarrierInitRequest{SOPIN: "so", UserPIN: pin})
	require.NoError(t, receive(t, started))
	require.Len(t, recorder.secrets, 1)
	_, err := recorder.secrets[0].Open()
	require.Error(t, err, "the secret outlives the start")
	assert.Nil(t, cfg.SealSecret)

	h.gate.close()
	reply := receive(t, initReply)
	require.NoError(t, reply.err)
	assert.Equal(t, http.StatusServiceUnavailable, reply.code)
	assert.NotContains(t, reply.body, pin)
	require.NoError(t, h.app.Close(context.Background()))
	assert.NotEmpty(t, h.log.String())
	assert.NotContains(t, h.log.String(), pin)
}

// A start that provisions the platform builds the node twice. The operator
// answers once: the same /init stays open over the second build and gets its
// bundle, and after a restart one /unseal opens both builds.
func TestGate_AsksOnceWhenTheNodeIsBuiltTwice(t *testing.T) {
	cfg := gateConfig(t)
	pin := rand.Text()
	complete := func() error { return quicbaas.CompleteSealRecord(cfg.DataDir) }

	for _, route := range []string{"/init", "/unseal"} {
		h := newGateHarness(t, cfg)
		asked := &secretRecorder{nodeGate: h.gate}
		once := &nodeGateOnce{NodeGate: asked}
		h.app.NodeGate = once

		started := h.start()
		h.waitServing()
		var body any = &rest.BarrierInitRequest{SOPIN: "so", UserPIN: pin}
		if route == "/unseal" {
			body = &rest.BarrierUnsealRequest{Secret: pin}
		}
		reply := h.post(t.Context(), route, body)
		require.NoError(t, receive(t, started), route)
		require.NoError(t, h.app.Close(context.Background()))

		again := app.NewApp()
		again.Logger, again.QuicBaaSConfig, again.NodeGate = h.app.Logger, cfg, once
		h.app = again
		require.NoError(t, receive(t, h.start()), route)
		assert.Len(t, asked.secrets, 1, "the operator was asked again for %s", route)

		kept := once.kept
		once.forget()
		_, err := kept.Open()
		require.Error(t, err, "the kept secret outlives the start")
		if route == "/init" {
			issuer, _ := issuingInitService()
			require.NoError(t, h.gate.finish(t.Context(), issuer, complete))
		}
		answer := receive(t, reply)
		require.NoError(t, answer.err)
		assert.Equal(t, http.StatusOK, answer.code, route)
		require.NoError(t, again.Close(context.Background()))
	}
}

// The kept secret answers only after it opened the node, and a node that
// refuses it the second time has the operator asked.
func TestNodeGateOnce_AsksAgainAfterARefusal(t *testing.T) {
	gate := &scriptedGate{}
	once := &nodeGateOnce{NodeGate: gate}
	refused := &quicbaas.ErrSealSecretRequired{}
	for step, outcome := range []struct {
		err   error
		asked int
	}{
		{err: refused, asked: 1},
		{err: nil, asked: 2},
		{err: refused, asked: 2},
		{err: nil, asked: 3},
		{err: nil, asked: 3},
	} {
		secret, err := once.Secret(false)
		require.NoError(t, err)
		secret.Destroy()
		once.Started(outcome.err)
		assert.Equal(t, outcome.asked, gate.asked, "step %d", step)
	}
	once.forget()

	gate.err = errors.New("the gate is closed")
	_, err := once.Secret(false)
	require.ErrorIs(t, err, gate.err)
}

// scriptedGate counts the questions and hands out a new secret for each.
type scriptedGate struct {
	asked int
	err   error
}

func (g *scriptedGate) Secret(bool) (*secure.Secret, error) {
	if g.err != nil {
		return nil, g.err
	}
	g.asked++
	return secure.NewSecret([]byte(rand.Text()))
}

func (g *scriptedGate) Started(error) {}

// A split barrier on the built-in node ends the start with an error that names
// it. Nobody is asked for a secret and no node is built with another strategy.
func TestServe_SplitBarrierRefusedByName(t *testing.T) {
	cfg := gateConfig(t)
	cfg.BarrierSealStrategy = ""
	h := newGateHarness(t, cfg)
	h.app.BarrierConfig = &barrier.Config{
		SealStrategy: barrier.SealStrategyShamir, ShamirThreshold: 2, ShamirShares: 3,
	}
	err := receive(t, h.start())
	var unavailable *quicbaas.ErrSealStrategyUnavailable
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, barrier.SealStrategyShamir, unavailable.Strategy)
	assert.Contains(t, err.Error(), barrier.SealStrategyShamir)
	assert.False(t, h.gate.waiting())
	entries, readErr := os.ReadDir(cfg.DataDir)
	require.NoError(t, readErr)
	assert.Empty(t, entries)
}

// takeSecret is the app's side of one round: it takes the secret and reports
// how the start ended.
func takeSecret(t *testing.T, gate *nodeGate, setUp bool, outcome error) {
	t.Helper()
	secret, err := gate.Secret(setUp)
	require.NoError(t, err)
	secret.Destroy()
	gate.Started(outcome)
}

// askUntilClosed is an app that waits for a secret until the test ends.
func askUntilClosed(t *testing.T, gate *nodeGate) {
	secret, err := gate.Secret(false)
	assert.Error(t, err)
	assert.Nil(t, secret)
}

// openInit sends one /init and takes its secret with a start that succeeds.
func (h *gateHarness) openInit(ctx context.Context, req *rest.BarrierInitRequest) <-chan gateReply {
	h.t.Helper()
	taken := make(chan struct{})
	go func() {
		defer close(taken)
		takeSecret(h.t, h.gate, false, nil)
	}()
	h.waitServing()
	reply := h.post(ctx, "/init", req)
	receive(h.t, taken)
	return reply
}

func nothingToComplete() error { return nil }

// Once a user PIN sealed the node, the ceremony runs for that PIN only, also
// when the first caller is gone.
func TestGate_CeremonyOnlyForThePINThatSealedTheNode(t *testing.T) {
	h := newGateHarness(t, gateConfig(t))
	pin := rand.Text()
	ctx, leave := context.WithCancel(t.Context())
	reply := h.openInit(ctx, &rest.BarrierInitRequest{UserPIN: pin})
	leave()
	require.ErrorIs(t, receive(t, reply).err, context.Canceled)
	// The caller sees its own cancellation before the gate does.
	require.Eventually(t, func() bool {
		if !h.gate.initBusy.TryLock() {
			return false
		}
		h.gate.initBusy.Unlock()
		return true
	}, gateWait, 10*time.Millisecond, "the gate still serves the caller that left")

	issuer, backend := issuingInitService()
	finished := make(chan error, 1)
	go func() { finished <- h.gate.finish(t.Context(), issuer, nothingToComplete) }()
	receive(t, h.gate.issuerReady)

	// A caller that left gets no ceremony, although the issuer is ready. The
	// gate could pick either, so one try proves nothing.
	for range 50 {
		_, err := nodeGateInit{h.gate}.Initialize(ctx, &rest.BarrierInitRequest{UserPIN: pin})
		require.ErrorIs(t, err, context.Canceled)
	}
	other := h.request(t.Context(), http.MethodPost, "/init", &rest.BarrierInitRequest{UserPIN: rand.Text()})
	assert.Equal(t, http.StatusForbidden, other.code, other.body)
	assert.Zero(t, backend.called)
	same := h.request(t.Context(), http.MethodPost, "/init", &rest.BarrierInitRequest{UserPIN: pin})
	assert.Equal(t, http.StatusOK, same.code, same.body)
	require.NoError(t, receive(t, finished))
	assert.Equal(t, 1, backend.called)
}

// Every refusal of an /init is answered, and none of them opens the gate.
func TestGate_InitRefusals(t *testing.T) {
	pin := rand.Text()
	req := &rest.BarrierInitRequest{UserPIN: pin}

	t.Run("no PIN seals no node", func(t *testing.T) {
		h := newGateHarness(t, gateConfig(t))
		go askUntilClosed(t, h.gate)
		h.waitServing()
		assert.Equal(t, http.StatusBadRequest, h.request(t.Context(), http.MethodPost, "/init", &rest.BarrierInitRequest{}).code)
	})
	t.Run("a second request", func(t *testing.T) {
		h := newGateHarness(t, gateConfig(t))
		h.openInit(t.Context(), req)
		assert.Equal(t, http.StatusConflict, h.request(t.Context(), http.MethodPost, "/init", req).code)
	})
	for name, tc := range map[string]struct {
		outcome error
		want    int
	}{
		"refused secret": {&quicbaasserver.EmbeddedSealedBootError{Cause: errors.New(pin)}, http.StatusForbidden},
		"failed start":   {errors.New(pin), http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			h := newGateHarness(t, gateConfig(t))
			go takeSecret(t, h.gate, false, tc.outcome)
			h.waitServing()
			reply := h.request(t.Context(), http.MethodPost, "/init", req)
			assert.Equal(t, tc.want, reply.code)
			assert.NotContains(t, reply.body, pin)
			assert.True(t, h.gate.waiting())
		})
	}
	t.Run("the daemon starts over", func(t *testing.T) {
		h := newGateHarness(t, gateConfig(t))
		reply := h.openInit(t.Context(), req)
		go askUntilClosed(t, h.gate)
		assert.Equal(t, http.StatusServiceUnavailable, receive(t, reply).code)
	})
	t.Run("an earlier start ran the ceremony", func(t *testing.T) {
		h := newGateHarness(t, gateConfig(t))
		reply := h.openInit(t.Context(), req)
		recorded := false
		require.NoError(t, h.gate.finish(t.Context(), nil, func() error { recorded = true; return nil }))
		assert.True(t, recorded)
		assert.Equal(t, http.StatusConflict, receive(t, reply).code)
	})
	t.Run("the ceremony fails, then succeeds", func(t *testing.T) {
		h := newGateHarness(t, gateConfig(t))
		reply := h.openInit(t.Context(), req)
		issuer, backend := issuingInitService()
		backend.err = errors.New("ceremony failed")
		finished := make(chan error, 1)
		go func() { finished <- h.gate.finish(t.Context(), issuer, nothingToComplete) }()
		assert.Equal(t, http.StatusInternalServerError, receive(t, reply).code)
		select {
		case err := <-finished:
			t.Fatalf("a failed ceremony released the gate: %v", err)
		default:
		}
		backend.err = nil
		assert.Equal(t, http.StatusOK, h.request(t.Context(), http.MethodPost, "/init", req).code)
		require.NoError(t, receive(t, finished))
	})
}

// A bundle the record could not be written for still reaches the operator,
// and the daemon ends with the error of the record.
func TestGate_FailedRecordEndsTheStart(t *testing.T) {
	h := newGateHarness(t, gateConfig(t))
	reply := h.openInit(t.Context(), &rest.BarrierInitRequest{UserPIN: rand.Text()})
	issuer, _ := issuingInitService()
	unwritten := errors.New("record not written")
	require.ErrorIs(t, h.gate.finish(t.Context(), issuer, func() error { return unwritten }), unwritten)
	assert.Equal(t, http.StatusOK, receive(t, reply).code)
}

// A gate that ends hands out no secret, and a gate nobody asked has nothing to
// finish.
func TestGate_EndsWithoutASecret(t *testing.T) {
	h := newGateHarness(t, gateConfig(t))
	require.NoError(t, h.gate.finish(t.Context(), nil, func() error {
		t.Error("recorded a node nobody initialized")
		return nil
	}))
	h.gate.close()
	h.gate.close()
	_, err := h.gate.Secret(false)
	require.ErrorIs(t, err, errNodeGateClosed)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.gate.ctx = ctx
	h.gate.closed = make(chan struct{})
	_, err = h.gate.Secret(false)
	require.ErrorIs(t, err, context.Canceled)
}
