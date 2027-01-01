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

package bmc_test

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
)

// openGuard fails a cancellation test whose Open does not come back. An Open
// that honours its context returns in milliseconds and never waits for it.
const openGuard = 4 * time.Second

// openStep names the exchange of Open that a client datagram belongs to.
func openStep(packet []byte) string {
	if len(packet) < 6 {
		return "short datagram"
	}
	if packet[4] == 0x00 { // IPMI 1.5 session header without authentication
		return "auth capabilities"
	}
	switch packet[5] & 0x3F { // RMCP+ payload type
	case 0x10:
		return "open session"
	case 0x12:
		return "RAKP 1/2"
	case 0x14:
		return "RAKP 3/4"
	default:
		return "set privilege level"
	}
}

// startSilentAt relays datagrams between a client and the controller at
// upstream, except those of one exchange: it calls reached for the first of
// them and answers none.
func startSilentAt(t *testing.T, upstream *net.UDPAddr, step string, reached func()) *net.UDPAddr {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	back, err := net.DialUDP("udp", nil, upstream)
	if err != nil {
		front.Close()
		t.Fatalf("dial: %v", err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() {
		front.Close()
		back.Close()
		<-stopped
	})
	go func() {
		defer close(stopped)
		buf := make([]byte, 2048)
		for {
			n, client, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			switch openStep(buf[:n]) {
			case step:
				reached()
				continue
			case "auth capabilities":
				// The client only looks at the length of this answer.
				_, _ = front.WriteToUDP(make([]byte, 30), client)
				continue
			}
			if _, err := back.Write(buf[:n]); err != nil {
				return
			}
			if n, err = back.Read(buf); err != nil {
				return
			}
			_, _ = front.WriteToUDP(buf[:n], client)
		}
	}()
	return front.LocalAddr().(*net.UDPAddr)
}

// Open stops at once when its context is cancelled while it waits for the
// answer of any of its exchanges, and it closes its socket.
func TestRMCPSession_OpenCancelledInEachExchange(t *testing.T) {
	for _, step := range []string{"auth capabilities", "open session", "RAKP 1/2", "RAKP 3/4", "set privilege level"} {
		t.Run(step, func(t *testing.T) {
			sim := startSim(t, "admin", simPassword)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			addr := startSilentAt(t, sim.LocalAddr(), step, cancel)

			session := bmc.NewTestRMCPSession(&bmc.Config{
				Address:  addr.IP.String(),
				Port:     addr.Port,
				Username: "admin",
				Password: simPassword,
				Protocol: bmc.ProtocolIPMI,
			}, slog.Default())
			done := make(chan error, 1)
			go func() { done <- session.Open(ctx) }()

			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Errorf("Open error = %v, want context.Canceled", err)
				}
				if !session.SocketClosed() {
					t.Error("the socket is still open after a cancelled Open")
				}
			case <-time.After(openGuard):
				t.Error("Open still waits for the controller after its context was cancelled")
			}
			if ctx.Err() == nil {
				t.Errorf("Open never came to the exchange %q", step)
			}
		})
	}
}

// The context bounds only the opening: a session stays usable after the
// context it was opened with is cancelled.
func TestRMCPSession_OutlivesTheContextOfOpen(t *testing.T) {
	sim := startSim(t, "admin", simPassword)
	client, err := bmc.NewIPMIClientFactory(slog.Default()).NewClient(&bmc.Config{
		Address:  sim.LocalAddr().IP.String(),
		Port:     sim.LocalAddr().Port,
		Username: "admin",
		Password: simPassword,
		Protocol: bmc.ProtocolIPMI,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { client.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	if _, err := client.PowerStatus(ctx); err != nil {
		t.Fatalf("PowerStatus: %v", err)
	}
	cancel()
	if _, err := client.PowerStatus(context.Background()); err != nil {
		t.Errorf("PowerStatus after the first context ended: %v", err)
	}
}
