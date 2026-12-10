package gateway

import (
	"context"
	"log/slog"
	"sync"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/edge"
)

// buildEdge is the edge section: the onboarding listener of
// services/edge on the section's listen address, admitting devices only
// through the control plane's attestation verifier. Without a verifier the
// section is ErrRuntimeMissing: edge never admits a device on its own.
func buildEdge(g *Gateway) (backedService, error) {
	host := g.config.hostRuntime()
	if host.EdgeVerifier == nil {
		return nil, &ErrRuntimeMissing{Service: ServiceEdge}
	}
	return &edgeBackend{
		config:   *g.config.Edge,
		verifier: host.EdgeVerifier,
		logger:   host.Logger,
	}, nil
}

// edgeBackend adapts edge.Service to backedService.
type edgeBackend struct {
	config   EdgeConfig
	verifier edge.Verifier
	logger   *slog.Logger

	mu      sync.Mutex
	service *edge.Service
}

// Start binds the onboarding listener; a bind failure is edge.ErrListen.
func (b *edgeBackend) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.service != nil {
		return nil
	}
	service, err := edge.New(edge.Config{
		Listen:     b.config.Listen,
		MaxDevices: b.config.MaxDevices,
		Verifier:   b.verifier,
		Logger:     b.logger,
	})
	if err != nil {
		return err
	}
	if err := service.Start(ctx); err != nil {
		return err
	}
	b.service = service
	return nil
}

// Stop closes the listener and every device session.
func (b *edgeBackend) Stop(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.service == nil {
		return nil
	}
	service := b.service
	b.service = nil
	return service.Stop()
}

// Active reports whether the listener is bound.
func (b *edgeBackend) Active() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.service != nil && b.service.Running()
}

// Healthy reports whether the listener is bound.
func (b *edgeBackend) Healthy() bool { return b.Active() }
