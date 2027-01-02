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

package rmcpsim_test

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/rmcpsim"
)

func consoleClient(t *testing.T, sim *rmcpsim.Simulator) bmc.Client {
	t.Helper()
	client, err := bmc.NewIPMIClientFactory(slog.Default()).NewClient(&bmc.Config{
		Address:  sim.LocalAddr().IP.String(),
		Port:     sim.LocalAddr().Port,
		Username: "admin",
		Password: simPassword,
		Protocol: bmc.ProtocolIPMI,
		// Without it the client looks for a Redfish service to learn it.
		SOLPayloadInstance: 1,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func readEcho(t *testing.T, console io.Reader, want string) {
	t.Helper()
	var got strings.Builder
	buf := make([]byte, 1024)
	for got.Len() < len(want) {
		n, err := console.Read(buf)
		if err != nil {
			t.Fatalf("Read after %q: %v", got.String(), err)
		}
		got.Write(buf[:n])
	}
	if got.String() != want {
		t.Fatalf("echo = %q, want %q", got.String(), want)
	}
}

func TestSimulator_ConsoleEchoes(t *testing.T) {
	sim, err := rmcpsim.New(rmcpsim.Options{Addr: "127.0.0.1:0", Username: "admin", Password: simPassword})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sim.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer sim.Stop()

	console, err := consoleClient(t, sim).Console(t.Context())
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	// More packets than there are sequence numbers.
	for range 20 {
		if _, err := console.Write([]byte("uname\r")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		readEcho(t, console, "uname\r")
	}
	if err := console.SendBreak(); err != nil {
		t.Fatalf("SendBreak: %v", err)
	}
	readEcho(t, console, rmcpsim.ConsoleBreakEcho)

	second := consoleClient(t, sim)
	if refused, err := second.Console(t.Context()); err == nil {
		_ = refused.Close()
		t.Fatal("a second console opened while the first was open")
	}
	// The machine is silent, so the console has a read pending. The close ends
	// it instead of waiting out the 5 seconds a read may take.
	start := time.Now()
	if err := console.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("Close took %v", took)
	}
	reopened, err := second.Console(t.Context())
	if err != nil {
		t.Fatalf("Console after the first closed: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// The client takes 1024 packets of output and leaves the rest with the
// controller until somebody reads. None of it is lost.
func TestSimulator_ConsoleKeepsOutputNobodyReads(t *testing.T) {
	sim, err := rmcpsim.New(rmcpsim.Options{Addr: "127.0.0.1:0", Username: "admin", Password: simPassword})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := sim.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer sim.Stop()
	console, err := consoleClient(t, sim).Console(t.Context())
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	defer func() { _ = console.Close() }()

	const (
		clientPackets = 1024
		packetChars   = 251
	)
	var input strings.Builder
	for line := 0; input.Len() < (clientPackets+100)*packetChars; line++ {
		fmt.Fprintf(&input, "line %d\r", line)
	}
	if n, err := console.Write([]byte(input.String())); err != nil || n != input.Len() {
		t.Fatalf("Write = %d of %d, %v", n, input.Len(), err)
	}
	readEcho(t, console, input.String())
}
