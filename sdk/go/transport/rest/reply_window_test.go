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

package rest

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// slowReplyTimeout is the adapter's timeout in the reply window tests.
const slowReplyTimeout = 100 * time.Millisecond

// slowReplyAdapter returns an adapter with slowReplyTimeout against a server
// that answers after delay, or gives up when the client does.
func slowReplyAdapter(t *testing.T, delay time.Duration) *Adapter {
	t.Helper()
	a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" {
			w.WriteHeader(http.StatusOK)
			return
		}
		// The server notices a client that left only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":200,"success":true,"payload":{"macs":["00:25:90:aa:bb:01"]}}`))
	})
	a.httpClient.Timeout = slowReplyTimeout
	return a
}

// A discovery that answers after the adapter's timeout still arrives.
func TestBMCDiscoverMACs_ReplySlowerThanTheTimeoutArrives(t *testing.T) {
	a := slowReplyAdapter(t, 4*slowReplyTimeout)

	resp := &platformv1.BMCDiscoverMACsResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.BMCService_DiscoverMACs_FullMethodName,
		&platformv1.BMCDiscoverMACsRequest{ProfileId: 42}, resp); err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if got := resp.GetMacs(); len(got) != 1 || got[0] != "00:25:90:aa:bb:01" {
		t.Errorf("macs = %v, want [00:25:90:aa:bb:01]", got)
	}
}

// The caller's own deadline ends a discovery before its window does.
func TestBMCDiscoverMACs_CallerDeadlineEndsTheCall(t *testing.T) {
	a := slowReplyAdapter(t, time.Minute)
	// Longer than the adapter's timeout, so only the caller's deadline can
	// end the call at this point.
	const deadline = 3 * slowReplyTimeout
	// Read before the context is made: the deadline counts from there, so a
	// pause after it cannot make the call look shorter than the deadline.
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()

	err := a.Connection().Invoke(ctx, platformv1.BMCService_DiscoverMACs_FullMethodName,
		&platformv1.BMCDiscoverMACsRequest{ProfileId: 42}, &platformv1.BMCDiscoverMACsResponse{})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("Invoke error = %v, want a timeout", err)
	}
	if elapsed < deadline || elapsed > 30*time.Second {
		t.Errorf("the call ended after %v, want at the caller's deadline of %v", elapsed, deadline)
	}
}

// A method without a window keeps the adapter's timeout.
func TestInvoke_MethodWithoutAWindowKeepsTheTimeout(t *testing.T) {
	a := slowReplyAdapter(t, time.Minute)

	err := a.Connection().Invoke(context.Background(), platformv1.BMCService_PowerStatus_FullMethodName,
		&platformv1.BMCPowerStatusRequest{ProfileId: 42}, &platformv1.BMCPowerStatusResponse{})
	if err == nil || !strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
		t.Fatalf("Invoke error = %v, want a timeout", err)
	}
}

func TestClientWithin(t *testing.T) {
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}

	if got := clientWithin(client, time.Second); got != client {
		t.Error("a shorter window did not keep the client")
	}
	unlimited := &http.Client{}
	if got := clientWithin(unlimited, time.Minute); got != unlimited {
		t.Error("a client without a timeout was given one")
	}
	got := clientWithin(client, time.Minute)
	if got.Timeout != time.Minute || got.Transport != client.Transport {
		t.Errorf("clientWithin(1m) = timeout %v, want 1m on the shared transport", got.Timeout)
	}
	if client.Timeout != 5*time.Second {
		t.Errorf("the client's own timeout changed to %v", client.Timeout)
	}
}
