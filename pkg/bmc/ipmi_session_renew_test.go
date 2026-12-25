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
	"sync/atomic"
	"testing"
	"time"
)

// renewableFake is a fake session that a test can declare unusable.
type renewableFake struct {
	*fakeIPMISession
	dead      atomic.Bool
	abandoned atomic.Int32
}

func newRenewableFake() *renewableFake {
	f := &renewableFake{fakeIPMISession: newFakeIPMISession()}
	f.responses[ipmiKey(netFnChassis, cmdChassisStatus)] = []byte{0x01, 0x00, 0x00}
	return f
}

func (f *renewableFake) unusable() bool { return f.dead.Load() }

func (f *renewableFake) abandon() { f.abandoned.Add(1) }

// renewClient returns a client whose opener hands out the given sessions in
// order; a nil entry is a failed open.
func renewClient(sessions ...*renewableFake) *ipmiClient {
	var mu sync.Mutex
	c := newIPMIClient(&Config{
		Address:            "127.0.0.1",
		Port:               623,
		Username:           "admin",
		Password:           "secret",
		Protocol:           ProtocolIPMI,
		SOLPayloadInstance: 1,
	}, slog.Default())
	c.openSession = func(context.Context, *Config, *slog.Logger) (ipmiSession, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(sessions) == 0 {
			return nil, errors.New("no more sessions")
		}
		next := sessions[0]
		sessions = sessions[1:]
		if next == nil {
			return nil, errors.New("BMC is restarting")
		}
		return next, nil
	}
	return c
}

func mustPowerOn(t *testing.T, c *ipmiClient) {
	t.Helper()
	state, err := c.PowerStatus(context.Background())
	if err != nil {
		t.Fatalf("PowerStatus: %v", err)
	}
	if state != PowerStateOn {
		t.Fatalf("PowerStatus = %q, want %q", state, PowerStateOn)
	}
}

func TestIPMIClient_ReplacesUnusableSession(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	c := renewClient(first, second)
	t.Cleanup(func() { c.Close() })

	mustPowerOn(t, c)
	first.dead.Store(true)

	// Many callers share the client: one of them replaces the session.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.PowerStatus(context.Background()); err != nil {
				t.Errorf("PowerStatus after the session was lost: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := first.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("unusable session carried %d commands, want 1 (before it was lost)", got)
	}
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 8 {
		t.Errorf("new session carried %d commands, want 8", got)
	}
	if got := first.abandoned.Load(); got != 1 {
		t.Errorf("unusable session abandoned %d times, want 1", got)
	}
}

func TestIPMIClient_FailedReplacementIsRetried(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	c := renewClient(first, nil, second)
	t.Cleanup(func() { c.Close() })

	mustPowerOn(t, c)
	first.dead.Store(true)

	var connErr ErrConnectionFailed
	if _, err := c.PowerStatus(context.Background()); !errors.As(err, &connErr) {
		t.Fatalf("error = %v, want ErrConnectionFailed while the BMC restarts", err)
	}
	mustPowerOn(t, c)
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("new session carried %d commands, want 1", got)
	}
}

func TestIPMIClient_ConsoleKeepsItsSession(t *testing.T) {
	first, second := newRenewableFake(), newRenewableFake()
	first.activateSOL = func(instance byte) (*SOLSession, error) { return fakeSOLSession(instance), nil }
	c := renewClient(first, second)
	t.Cleanup(func() { c.Close() })

	sol, err := c.Console(context.Background())
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	first.dead.Store(true)
	start := time.Now()
	mustPowerOn(t, c)
	if waited := time.Since(start); waited >= sessionDrainTimeout {
		t.Errorf("operation waited %v for an open console, want no wait", waited)
	}
	if got := first.abandoned.Load(); got != 0 {
		t.Fatalf("session abandoned %d times under an open console, want 0", got)
	}

	if err := sol.Close(); err != nil {
		t.Fatalf("console Close: %v", err)
	}
	mustPowerOn(t, c)
	if got := second.countSends(netFnChassis, cmdChassisStatus); got != 1 {
		t.Errorf("new session carried %d commands after the console closed, want 1", got)
	}
}

func TestRMCPSession_UnansweredCommandLosesSession(t *testing.T) {
	s, listener := loopbackSession(t, 50*time.Millisecond)
	if s.unusable() {
		t.Fatal("a session that has sent nothing is reported unusable")
	}

	var recvErr ErrUDPRecv
	if _, err := s.Send(netFnChassis, cmdChassisStatus, nil); !errors.As(err, &recvErr) {
		t.Fatalf("error = %v, want ErrUDPRecv", err)
	}
	if !s.unusable() {
		t.Fatal("session still reported usable after an unanswered command")
	}

	s.abandon()
	buf := make([]byte, maxUDPRecvSize)
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"the unanswered command", "Close Session"} {
		if _, _, err := listener.ReadFromUDP(buf); err != nil {
			t.Fatalf("%s never reached the BMC: %v", want, err)
		}
	}
	if _, err := s.Send(netFnChassis, cmdChassisStatus, nil); !errors.As(err, new(ErrSessionClosed)) {
		t.Fatalf("error = %v, want ErrSessionClosed after abandon", err)
	}
}

func TestRMCPSession_UsableAfterAnswer(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		idle     time.Duration
		unusable bool
	}{
		{name: "answered", idle: time.Second},
		{name: "refused by the BMC", err: ErrCompletionCode{Code: 0xC1}},
		{name: "answer to another command", err: ErrResponseMismatch{}, unusable: true},
		{name: "failed integrity check", err: ErrIntegrityCheckFailed{}, unusable: true},
		{name: "idle past the limit", idle: sessionIdleLimit + time.Second, unusable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestSOLSession(t)
			s.noteAnswer(tt.err)
			if tt.idle != 0 {
				at := time.Now().Add(-tt.idle)
				s.lastAnswer.Store(&at)
			}
			if got := s.unusable(); got != tt.unusable {
				t.Errorf("unusable = %v, want %v", got, tt.unusable)
			}
		})
	}
}
