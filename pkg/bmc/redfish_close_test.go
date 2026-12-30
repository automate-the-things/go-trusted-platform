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

package bmc

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
)

func closeTestConfig() *Config {
	return &Config{
		Address:  "192.0.2.9",
		Port:     443,
		Protocol: ProtocolRedfish,
		Username: "admin",
		Password: "password",
	}
}

func TestRedfishClient_CloseDestroysPassword(t *testing.T) {
	c, err := newRedfishClient(closeTestConfig(), slog.Default())
	if err != nil {
		t.Fatalf("newRedfishClient: %v", err)
	}
	if !c.transport.password.IsAlive() {
		t.Fatal("password is not alive before Close")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if c.transport.password.IsAlive() {
		t.Fatal("password is alive after Close")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := c.PowerStatus(context.Background()); !errors.As(err, new(ErrClientClosed)) {
		t.Fatalf("PowerStatus after Close = %v, want ErrClientClosed", err)
	}
	if err := c.transport.applyAuth(nil); !errors.Is(err, ErrSecretDestroyed) {
		t.Fatalf("applyAuth after Close = %v, want ErrSecretDestroyed", err)
	}
}

// barrierRedfishFactory builds real Redfish clients and holds each NewClient
// call until both callers have built theirs, so both first requests race to
// store a client and one of them loses.
type barrierRedfishFactory struct {
	built   sync.WaitGroup
	mu      sync.Mutex
	clients []*redfishClient
}

func (f *barrierRedfishFactory) NewClient(config *Config) (Client, error) {
	c, err := newRedfishClient(config, slog.Default())
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.clients = append(f.clients, c)
	f.mu.Unlock()
	f.built.Done()
	f.built.Wait()
	return c, nil
}

func TestService_DuplicateRedfishClientPasswordDestroyed(t *testing.T) {
	factory := &barrierRedfishFactory{}
	factory.built.Add(2)
	svc, err := NewService(ServiceParams{
		Factory:  factory,
		Profiles: &mockProfileStore{configs: map[uint64]*Config{1: closeTestConfig()}},
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	var wg sync.WaitGroup
	got := make([]*cachedClient, 2)
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = svc.clientFor(context.Background(), 1)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("clientFor %d: %v", i, err)
		}
	}
	if got[0] != got[1] {
		t.Fatal("concurrent first requests returned different clients")
	}

	factory.mu.Lock()
	defer factory.mu.Unlock()
	if len(factory.clients) != 2 {
		t.Fatalf("factory built %d clients, want 2", len(factory.clients))
	}
	live := 0
	for _, c := range factory.clients {
		if c.transport.password.IsAlive() {
			live++
			if Client(c) != got[0].Client {
				t.Fatal("the client with a live password is not the stored one")
			}
		}
	}
	if live != 1 {
		t.Fatalf("%d clients hold a live password, want 1", live)
	}

	// Service.Close waits for the operations clientFor started.
	for _, c := range got {
		c.release()
	}
	if err := svc.Close(); err != nil {
		t.Fatalf("Service.Close: %v", err)
	}
	for i, c := range factory.clients {
		if c.transport.password.IsAlive() {
			t.Fatalf("client %d holds a live password after Service.Close", i)
		}
	}
}
