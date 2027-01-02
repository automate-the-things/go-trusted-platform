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
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"
)

// consoleClient is a client whose console is a session the test controls.
type consoleClient struct {
	*MockClient
	sol *SOLSession
	err error
}

func (c *consoleClient) Console(ctx context.Context) (*SOLSession, error) {
	_, _ = c.MockClient.Console(ctx)
	if c.err != nil {
		return nil, c.err
	}
	return c.sol, nil
}

// consoleHarness is a service whose factory hands out one consoleClient for
// each open, in order.
type consoleHarness struct {
	svc     *Service
	config  *Config
	clients []*consoleClient
	built   int
}

// endpointProfiles is the mock store with the lookups a console needs.
type endpointProfiles struct{ *mockProfileStore }

func (p endpointProfiles) Endpoint(ctx context.Context, id uint64) (*Config, error) {
	return p.Get(ctx, id)
}

func (p endpointProfiles) Account(ctx context.Context, id uint64, check func(*Config) error) (*Config, error) {
	config, err := p.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return config, check(config)
}

func newConsoleHarness(t *testing.T, address string, clients ...*consoleClient) *consoleHarness {
	t.Helper()
	h := &consoleHarness{clients: clients, config: &Config{Address: address, Protocol: ProtocolIPMI, Username: "u", Password: "p"}}
	svc, err := NewService(ServiceParams{
		Factory: &MockClientFactory{ClientFn: func(*Config) (Client, error) {
			client := h.clients[h.built]
			h.built++
			return client, nil
		}},
		Profiles: endpointProfiles{&mockProfileStore{configs: map[uint64]*Config{1: h.config}}},
		Logger:   slog.Default(),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	h.svc = svc
	return h
}

func newConsoleClient() *consoleClient {
	return &consoleClient{MockClient: NewMockClient(), sol: fakeSOLSession(1)}
}

func admitAll(string) error { return nil }

// waitConsoleFree waits until the machine of config can be claimed again.
func waitConsoleFree(t *testing.T, config *Config) {
	t.Helper()
	for {
		release, err := ClaimConsole(config)
		if err == nil {
			release()
			return
		}
		select {
		case <-t.Context().Done():
			t.Fatal("the console was not freed")
		case <-time.After(time.Millisecond):
		}
	}
}

func TestConsoleSessions_SecondIsRefused(t *testing.T) {
	h := newConsoleHarness(t, "198.51.100.10", newConsoleClient(), newConsoleClient())
	first, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
	if err != nil {
		t.Fatalf("first OpenConsole: %v", err)
	}

	admitted := false
	_, err = h.svc.OpenConsole(t.Context(), 1, func(string) error { admitted = true; return nil })
	if !errors.As(err, new(ErrConsoleInUse)) {
		t.Fatalf("second OpenConsole = %v, want ErrConsoleInUse", err)
	}
	if admitted || h.built != 1 {
		t.Errorf("the refused open reached admit (%v) or the controller (%d clients)", admitted, h.built)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	again, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
	if err != nil {
		t.Fatalf("OpenConsole after the close: %v", err)
	}
	// A late second close of the first console must not free the new one.
	if err := first.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := ClaimConsole(h.config); !errors.As(err, new(ErrConsoleInUse)) {
		t.Errorf("claim beside the open console = %v, want ErrConsoleInUse", err)
	}
	if err := again.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// The transcript of an installer's boot claims the console with ClaimConsole.
func TestConsoleSessions_BootTranscriptHoldsTheSession(t *testing.T) {
	h := newConsoleHarness(t, "198.51.100.11", newConsoleClient())
	release, err := ClaimConsole(&Config{Address: " 198.51.100.11 ", Port: ipmiDefaultPort})
	if err != nil {
		t.Fatalf("ClaimConsole: %v", err)
	}
	if _, err := h.svc.OpenConsole(t.Context(), 1, admitAll); !errors.As(err, new(ErrConsoleInUse)) {
		t.Fatalf("OpenConsole during the boot = %v, want ErrConsoleInUse", err)
	}
	if h.built != 0 {
		t.Errorf("the controller was contacted %d times, want 0", h.built)
	}
	release()
	console, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
	if err != nil {
		t.Fatalf("OpenConsole after the boot: %v", err)
	}
	// The boot's release must not free the console that is open now.
	release()
	if _, err := ClaimConsole(h.config); !errors.As(err, new(ErrConsoleInUse)) {
		t.Errorf("claim beside the open console = %v, want ErrConsoleInUse", err)
	}
	if err := console.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestConsoleSessions_FreedWhenTheStreamBreaks(t *testing.T) {
	t.Run("the controller ends the output", func(t *testing.T) {
		client := newConsoleClient()
		h := newConsoleHarness(t, "198.51.100.12", client)
		console, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
		if err != nil {
			t.Fatalf("OpenConsole: %v", err)
		}
		close(client.sol.output)
		if _, err := console.Read(make([]byte, 8)); err != io.EOF {
			t.Fatalf("Read = %v, want io.EOF", err)
		}
		waitConsoleFree(t, h.config)
		if client.CloseCalls() != 1 {
			t.Errorf("client closed %d times, want 1", client.CloseCalls())
		}
	})
	t.Run("a write fails", func(t *testing.T) {
		// The session has no connection, so every write fails.
		h := newConsoleHarness(t, "198.51.100.13", newConsoleClient())
		console, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
		if err != nil {
			t.Fatalf("OpenConsole: %v", err)
		}
		if _, err := console.Write([]byte("x")); err == nil {
			t.Fatal("Write on a lost connection must fail")
		}
		waitConsoleFree(t, h.config)
	})
	t.Run("a serial break fails", func(t *testing.T) {
		h := newConsoleHarness(t, "198.51.100.14", newConsoleClient())
		console, err := h.svc.OpenConsole(t.Context(), 1, admitAll)
		if err != nil {
			t.Fatalf("OpenConsole: %v", err)
		}
		if err := console.SendBreak(); err == nil {
			t.Fatal("SendBreak on a lost connection must fail")
		}
		waitConsoleFree(t, h.config)
	})
	t.Run("the context ends", func(t *testing.T) {
		client := newConsoleClient()
		h := newConsoleHarness(t, "198.51.100.15", client)
		ctx, cancel := context.WithCancel(t.Context())
		if _, err := h.svc.OpenConsole(ctx, 1, admitAll); err != nil {
			t.Fatalf("OpenConsole: %v", err)
		}
		cancel()
		waitConsoleFree(t, h.config)
		if client.sol.active.Load() || client.CloseCalls() != 1 {
			t.Errorf("session active = %v, client closed %d times; want false, 1", client.sol.active.Load(), client.CloseCalls())
		}
	})
}

// An open that fails at any step leaves the console free.
func TestConsoleSessions_FreedWhenTheOpenFails(t *testing.T) {
	refused := errors.New("refused")
	elsewhere := ErrSOLActivateFailed{Cause: ErrCompletionCode{Code: ccPayloadActiveElsewhere, Command: cmdActivatePayload, NetFn: netFnApp}}
	for _, tc := range []struct {
		name  string
		admit func(string) error
		err   error
		want  func(error) bool
		built int
	}{
		{"admit refuses", func(string) error { return refused }, nil, func(err error) bool { return errors.Is(err, refused) }, 0},
		{"another program holds the console", admitAll, elsewhere, func(err error) bool { return errors.As(err, new(ErrConsoleInUse)) }, 1},
		{"the client has no console", admitAll, ErrUnsupportedOperation{Operation: "console"}, func(err error) bool { return errors.As(err, new(ErrNoConsole)) }, 1},
		{"the controller refuses", admitAll, refused, func(err error) bool { return errors.Is(err, refused) }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := newConsoleClient()
			client.err = tc.err
			h := newConsoleHarness(t, "198.51.100.16", client)
			if _, err := h.svc.OpenConsole(t.Context(), 1, tc.admit); !tc.want(err) {
				t.Fatalf("OpenConsole = %v", err)
			}
			if h.built != tc.built || client.CloseCalls() != int64(tc.built) {
				t.Errorf("clients built %d and closed %d, want %d of each", h.built, client.CloseCalls(), tc.built)
			}
			waitConsoleFree(t, h.config)
		})
	}
}

// endpointStore answers the machine of a profile apart from its account, and
// lists the order of the calls.
type endpointStore struct {
	endpoint, config *Config
	getErr           error
	calls            []string
}

func (s *endpointStore) Endpoint(context.Context, uint64) (*Config, error) {
	s.calls = append(s.calls, "endpoint")
	return s.endpoint, nil
}

func (s *endpointStore) Get(context.Context, uint64) (*Config, error) {
	s.calls = append(s.calls, "get")
	return s.config, s.getErr
}

func (s *endpointStore) Account(_ context.Context, _ uint64, check func(*Config) error) (*Config, error) {
	if s.config != nil {
		if err := check(s.config); err != nil {
			return nil, err
		}
	}
	s.calls = append(s.calls, "account")
	return s.config, s.getErr
}

// A store that can only read the whole profile opens no console: nothing is
// read, claimed or recorded.
func TestOpenConsole_StoreWithoutEndpointIsRefused(t *testing.T) {
	store := &getOnlyStore{}
	svc, err := NewService(ServiceParams{Factory: &MockClientFactory{}, Profiles: store, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	admitted := false
	_, err = svc.OpenConsole(t.Context(), 1, func(string) error { admitted = true; return nil })
	if !errors.As(err, new(ErrConsoleProfileStore)) {
		t.Fatalf("OpenConsole = %v, want ErrConsoleProfileStore", err)
	}
	if store.reads != 0 || admitted {
		t.Errorf("%d account reads, admitted = %v; want neither", store.reads, admitted)
	}
}

// getOnlyStore counts the reads of the account.
type getOnlyStore struct{ reads int }

func (s *getOnlyStore) Get(context.Context, uint64) (*Config, error) {
	s.reads++
	return &Config{Address: "198.51.100.20", Protocol: ProtocolIPMI}, nil
}

// Reading the account can sign in to the controller, so it follows admit.
func TestOpenConsole_ReadsTheAccountAfterAdmit(t *testing.T) {
	fault := errors.New("fault")
	machine := &Config{Address: "198.51.100.18", Protocol: ProtocolIPMI}
	for _, tc := range []struct {
		name     string
		admitErr error
		getErr   error
		config   *Config
		want     func(error) bool
		calls    []string
		built    int
	}{
		{"opens", nil, nil, machine, func(err error) bool { return err == nil }, []string{"endpoint", "admit", "account"}, 1},
		{"admit refuses", fault, nil, machine, func(err error) bool { return errors.Is(err, fault) }, []string{"endpoint", "admit"}, 0},
		{"the account fails", nil, fault, nil, func(err error) bool { return errors.Is(err, fault) }, []string{"endpoint", "admit", "account"}, 0},
		{"the address changed", nil, nil, &Config{Address: "198.51.100.19", Protocol: ProtocolIPMI},
			func(err error) bool { return errors.As(err, new(ErrConsoleMachineChanged)) }, []string{"endpoint", "admit"}, 0},
		{"the protocol changed", nil, nil, &Config{Address: machine.Address, Protocol: ProtocolRedfish},
			func(err error) bool { return errors.As(err, new(ErrConsoleMachineChanged)) }, []string{"endpoint", "admit"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &endpointStore{endpoint: machine, config: tc.config, getErr: tc.getErr}
			built := 0
			svc, err := NewService(ServiceParams{
				Factory: &MockClientFactory{ClientFn: func(*Config) (Client, error) {
					built++
					return newConsoleClient(), nil
				}},
				Profiles: store,
				Logger:   slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			console, err := svc.OpenConsole(t.Context(), 1, func(string) error {
				store.calls = append(store.calls, "admit")
				return tc.admitErr
			})
			if !tc.want(err) {
				t.Fatalf("OpenConsole = %v", err)
			}
			if !slices.Equal(store.calls, tc.calls) || built != tc.built {
				t.Errorf("calls = %v with %d clients, want %v with %d", store.calls, built, tc.calls, tc.built)
			}
			if console != nil {
				if err := console.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			}
			waitConsoleFree(t, machine)
		})
	}
}

// reusingStore hands out one config for every call, which a test changes to
// another machine.
type reusingStore struct {
	config *Config
	checks int
}

func (s *reusingStore) Endpoint(context.Context, uint64) (*Config, error) { return s.config, nil }

func (s *reusingStore) Get(context.Context, uint64) (*Config, error) { return s.config, nil }

func (s *reusingStore) Account(_ context.Context, _ uint64, check func(*Config) error) (*Config, error) {
	s.checks++
	return s.config, check(s.config)
}

// uncheckedStore returns the account without the check.
type uncheckedStore struct{ *reusingStore }

func (s uncheckedStore) Account(context.Context, uint64, func(*Config) error) (*Config, error) {
	s.checks++
	return s.config, nil
}

// A store that changes the config it handed out to another machine during the
// admission opens no console on that machine.
func TestOpenConsole_StoreReusesItsConfig(t *testing.T) {
	const claimed, other = "198.51.100.21", "198.51.100.22"
	for _, tc := range []struct {
		name  string
		store func(*reusingStore) ProfileEndpointStore
	}{
		{"the store checks", func(s *reusingStore) ProfileEndpointStore { return s }},
		{"the store does not check", func(s *reusingStore) ProfileEndpointStore { return uncheckedStore{s} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := &reusingStore{config: &Config{Address: claimed, Protocol: ProtocolIPMI}}
			built := 0
			svc, err := NewService(ServiceParams{
				Factory: &MockClientFactory{ClientFn: func(*Config) (Client, error) {
					built++
					return newConsoleClient(), nil
				}},
				Profiles: tc.store(shared),
				Logger:   slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			_, err = svc.OpenConsole(t.Context(), 1, func(address string) error {
				if address != claimed {
					t.Errorf("admit got %q, want %q", address, claimed)
				}
				shared.config.Address = other
				return nil
			})
			if !errors.As(err, new(ErrConsoleMachineChanged)) {
				t.Fatalf("OpenConsole = %v, want ErrConsoleMachineChanged", err)
			}
			if shared.checks != 1 || built != 0 {
				t.Errorf("%d account reads and %d clients, want 1 and 0", shared.checks, built)
			}
			waitConsoleFree(t, &Config{Address: claimed})
		})
	}
}

func TestOpenConsole_RedfishIsRefusedBeforeAdmit(t *testing.T) {
	h := newConsoleHarness(t, "198.51.100.17")
	h.config.Protocol = ProtocolRedfish
	_, err := h.svc.OpenConsole(t.Context(), 1, func(string) error {
		t.Error("admit was called")
		return nil
	})
	if !errors.As(err, new(ErrNoConsole)) {
		t.Fatalf("OpenConsole = %v, want ErrNoConsole", err)
	}
	if _, err := h.svc.OpenConsole(t.Context(), 2, admitAll); !errors.As(err, new(ErrProfileNotFound)) {
		t.Errorf("OpenConsole of an unknown profile = %v, want ErrProfileNotFound", err)
	}
}

func TestClaimConsole_OneMachine(t *testing.T) {
	if _, err := ClaimConsole(nil); !errors.As(err, new(ErrNilConfig)) {
		t.Errorf("ClaimConsole(nil) = %v, want ErrNilConfig", err)
	}
	for _, tc := range []struct {
		name string
		a, b Config
		same bool
	}{
		{"default port", Config{Address: "bmc-1.example"}, Config{Address: "BMC-1.example.", Port: 623}, true},
		{"IPv6 spellings", Config{Address: "2001:db8::1"}, Config{Address: "[2001:0db8:0::1]"}, true},
		{"mapped IPv4", Config{Address: "192.0.2.1"}, Config{Address: "::ffff:192.0.2.1"}, true},
		{"another port", Config{Address: "192.0.2.1"}, Config{Address: "192.0.2.1", Port: 6230}, false},
		{"another address", Config{Address: "192.0.2.1"}, Config{Address: "192.0.2.2"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := consoleKey(&tc.a) == consoleKey(&tc.b); got != tc.same {
				t.Errorf("%q and %q one machine = %v, want %v", consoleKey(&tc.a), consoleKey(&tc.b), got, tc.same)
			}
		})
	}
}

// A SOL packet with the deactivating status ends the output after its last
// characters, so a reader learns that the controller closed the console.
func TestSOLSession_ControllerEndsThePayload(t *testing.T) {
	s, listener := loopbackSession(t, 200*time.Millisecond)
	sol := &SOLSession{
		session:  s,
		logger:   slog.Default(),
		output:   make(chan []byte, 16),
		done:     make(chan struct{}),
		loopDone: make(chan struct{}),
	}
	sol.active.Store(true)
	go sol.receiveLoop()

	// The first packet tells the listener where the session is.
	if err := sol.writePacket(1, 0, []byte("hi")); err != nil {
		t.Fatalf("writePacket: %v", err)
	}
	_, from, err := listener.ReadFromUDP(make([]byte, maxUDPRecvSize))
	if err != nil {
		t.Fatalf("ReadFromUDP: %v", err)
	}
	packet, err := s.wrapSOLPayload([]byte{1, 0, 0, solStatusDeactivating, 'b', 'y', 'e'})
	if err != nil {
		t.Fatalf("wrapSOLPayload: %v", err)
	}
	if _, err := listener.WriteToUDP(packet, from); err != nil {
		t.Fatalf("WriteToUDP: %v", err)
	}

	buf := make([]byte, 16)
	n, err := sol.Read(buf)
	if err != nil || string(buf[:n]) != "bye" {
		t.Fatalf("Read = %q, %v; want the last characters", buf[:n], err)
	}
	if _, err := sol.Read(buf); err != io.EOF {
		t.Fatalf("Read after the end = %v, want io.EOF", err)
	}
}
