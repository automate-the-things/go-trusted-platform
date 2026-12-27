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

package mcp

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// swapStdio replaces the process's stdin and stdout with pipes and returns
// the ends a client holds.
func swapStdio(t *testing.T) (stdin *os.File, stdout *bufio.Reader) {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("open the stdin pipe: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("open the stdout pipe: %v", err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = inR, outW
	t.Cleanup(func() {
		os.Stdin, os.Stdout = oldIn, oldOut
		_ = inW.Close()
		_ = outW.Close()
		_ = outR.Close()
	})
	return inW, bufio.NewReader(outR)
}

// stopWithin fails the test when Stop does not return in time.
func stopWithin(t *testing.T, server *Server) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- server.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return while stdin was idle")
	}
}

// A stdio server stops while its client is idle, can be started and stopped
// again, and still answers the requests that follow.
func TestServer_StdioStopsAndRestarts(t *testing.T) {
	stdin, stdout := swapStdio(t)
	config := DefaultConfig()
	config.Transport = "stdio"
	server := NewServer(newMockServiceProvider(), config, newTestLogger())

	if err := server.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	stopWithin(t, server)

	if err := server.Start(); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if _, err := stdin.WriteString("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\n"); err != nil {
		t.Fatalf("write the request: %v", err)
	}
	answer := make(chan string, 1)
	go func() {
		line, _ := stdout.ReadString('\n')
		answer <- line
	}()
	select {
	case line := <-answer:
		if !strings.Contains(line, "\"id\":7") {
			t.Fatalf("answer = %q, want the reply to request 7", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the restarted server did not answer")
	}
	stopWithin(t, server)
}

// Each input has its own lines: a call with another reader answers that
// reader's request, and a request the first reader holds waits for the next
// call with the first reader.
func TestServer_StdioInputsStayApart(t *testing.T) {
	config := DefaultConfig()
	config.Transport = "stdio"
	server := NewServer(newMockServiceProvider(), config, newTestLogger())
	request := func(id int) string {
		return fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"tools/list\"}\n", id)
	}

	first, client := io.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	server.readLines(first)
	// The write returns once the first reader's goroutine has the line.
	if _, err := client.Write([]byte(request(1))); err != nil {
		t.Fatalf("write the first request: %v", err)
	}

	var out bytes.Buffer
	server.handleStdioRequests(strings.NewReader(request(2)), &out)
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "\"id\":2") {
		t.Fatalf("second reader's answer = %q, want only the reply to request 2", got)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("close the first input: %v", err)
	}
	out.Reset()
	server.handleStdioRequests(first, &out)
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "\"id\":1") {
		t.Fatalf("first reader's answer = %q, want only the reply to request 1", got)
	}
}

// Stop before Start, and a second Stop, answer an error and leave the server
// able to start.
func TestServer_StopWhenNotRunning(t *testing.T) {
	swapStdio(t)
	config := DefaultConfig()
	config.Transport = "stdio"
	server := NewServer(newMockServiceProvider(), config, newTestLogger())

	if err := server.Stop(); err == nil {
		t.Fatal("Stop before Start answered no error")
	}
	for range 2 {
		if err := server.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		stopWithin(t, server)
		if err := server.Stop(); err == nil {
			t.Fatal("a second Stop answered no error")
		}
	}
}

// Start and Stop called at the same time neither race nor panic, and the
// server still starts and stops afterwards.
func TestServer_ConcurrentStartStop(t *testing.T) {
	for _, transport := range []string{"stdio", "http"} {
		t.Run(transport, func(t *testing.T) {
			swapStdio(t)
			config := DefaultConfig()
			config.Transport = transport
			config.HTTPAddr = "127.0.0.1:0"
			config.TLSConfig = newTestTLSConfig(t)
			server := NewServer(newMockServiceProvider(), config, newTestLogger())

			var wg sync.WaitGroup
			for range 4 {
				// Each call may find the server in the other state; only a
				// race or a panic is a fault here.
				wg.Go(func() {
					for range 50 {
						_ = server.Start()
					}
				})
				wg.Go(func() {
					for range 50 {
						_ = server.Stop()
					}
				})
			}
			wg.Wait()

			if server.IsRunning() {
				stopWithin(t, server)
			}
			if err := server.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			stopWithin(t, server)
		})
	}
}

// The HTTP transport serves again after a Stop, on the same address.
func TestServer_HTTPRestarts(t *testing.T) {
	cert, pool := newTestServerCertificate(t)
	config := DefaultConfig()
	config.Transport = "http"
	config.HTTPAddr = "127.0.0.1:0"
	config.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	server := NewServer(newMockServiceProvider(), config, newTestLogger())

	for run := range 2 {
		if err := server.Start(); err != nil {
			t.Fatalf("Start %d: %v", run, err)
		}
		// Later runs bind the address of the first.
		config.HTTPAddr = server.httpListener.Addr().String()
		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
		}
		resp, err := client.Get("https://" + config.HTTPAddr + "/health")
		if err != nil {
			t.Fatalf("health in run %d: %v", run, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("health in run %d = %d, want 200", run, resp.StatusCode)
		}
		client.CloseIdleConnections()
		stopWithin(t, server)
	}
}
