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

package capabilities

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/services/common"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

const testToken = "capabilities-test-token"

// newTestClient serves handler and returns a client that reaches it through
// the real REST adapter.
func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	adapter, err := rest.NewWithRoundTripper(server.URL, server.Client().Transport, testToken)
	if err != nil {
		t.Fatalf("NewWithRoundTripper: %v", err)
	}
	t.Cleanup(func() {
		if err := adapter.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	client, err := NewClient(adapter)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// reply answers every request with status and body.
func reply(t *testing.T, status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if _, err := io.WriteString(w, body); err != nil {
			t.Errorf("write reply: %v", err)
		}
	}
}

func TestList_ReturnsEveryFieldInServerOrder(t *testing.T) {
	// The order is not alphabetical, so a client that sorts fails.
	const body = `{"code":200,"error":"","success":true,"payload":{"capabilities":[
		{"op":"ntp","kind":"service","service":"ntp","enabled":true},
		{"op":"dns","kind":"service","service":"dns","enabled":false,"reason":"not-configured: dns"},
		{"op":"POST /api/v1/iam/x","kind":"route","service":"iam","enabled":false,"reason":"unimplemented"},
		{"op":"GET /api/v1/quicbaas/kv","kind":"route","enabled":false,"reason":"blocked: integration"},
		{"op":"future","kind":"widget","service":"later","enabled":false,"reason":"some new reason"}
	],"total":5,"enabled":1}}`
	want := &CapabilityList{
		Capabilities: []Capability{
			{Op: "ntp", Kind: KindService, Service: "ntp", Enabled: true},
			{Op: "dns", Kind: KindService, Service: "dns", Reason: ReasonNotConfigured + "dns"},
			{Op: "POST /api/v1/iam/x", Kind: KindRoute, Service: "iam", Reason: ReasonUnimplemented},
			{Op: "GET /api/v1/quicbaas/kv", Kind: KindRoute, Reason: ReasonBlockedIntegration},
			{Op: "future", Kind: "widget", Service: "later", Reason: "some new reason"},
		},
		Total:   5,
		Enabled: 1,
	}

	got, err := newTestClient(t, reply(t, http.StatusOK, body)).List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List = %+v, want %+v", got, want)
	}
}

func TestList_SendsAnAuthenticatedGet(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/capabilities" {
			t.Errorf("request = %s %s, want GET /api/v1/capabilities", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("Authorization = %q, want the bearer token", got)
		}
		reply(t, http.StatusOK, `{"code":200,"success":true,"payload":{"capabilities":[],"total":0,"enabled":0}}`)(w, r)
	})

	got, err := client.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if got.Capabilities == nil || len(got.Capabilities) != 0 {
		t.Errorf("Capabilities = %#v, want the server's empty list", got.Capabilities)
	}
}

func TestList_UnauthorizedKeepsTheStatus(t *testing.T) {
	client := newTestClient(t, reply(t, http.StatusUnauthorized, `{"code":401,"error":"unauthorized","success":false}`))

	list, err := client.List(context.Background())
	if list != nil {
		t.Errorf("List = %+v, want nil", list)
	}
	var failed ErrListFailed
	if !errors.As(err, &failed) {
		t.Fatalf("error = %v (%T), want ErrListFailed", err, err)
	}
	var status rest.ErrHTTPStatus
	if !errors.As(err, &status) {
		t.Fatalf("error = %v, want it to wrap rest.ErrHTTPStatus", err)
	}
	if status.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status.StatusCode)
	}
}

func TestList_BrokenBodyIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"not JSON":        `<html>gateway</html>`,
		"truncated":       `{"code":200,"success":true,"payload":{"capabilities":[{"op":"ntp"`,
		"list not a list": `{"code":200,"success":true,"payload":{"capabilities":"none"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			list, err := newTestClient(t, reply(t, http.StatusOK, body)).List(context.Background())
			if list != nil {
				t.Errorf("List = %+v, want nil", list)
			}
			var failed ErrListFailed
			if !errors.As(err, &failed) {
				t.Fatalf("error = %v (%T), want ErrListFailed", err, err)
			}
			var decode rest.ErrUnmarshalFailed
			if !errors.As(err, &decode) {
				t.Errorf("error = %v, want it to wrap rest.ErrUnmarshalFailed", err)
			}
		})
	}
}

func TestList_ReplyWithoutAListIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"empty body":   ``,
		"no payload":   `{"code":200,"error":"","success":true}`,
		"null payload": `{"code":200,"error":"","success":true,"payload":null}`,
		"no list":      `{"code":200,"error":"","success":true,"payload":{"total":3,"enabled":2}}`,
		"null list":    `{"code":200,"error":"","success":true,"payload":{"capabilities":null,"total":0,"enabled":0}}`,
	} {
		t.Run(name, func(t *testing.T) {
			list, err := newTestClient(t, reply(t, http.StatusOK, body)).List(context.Background())
			if list != nil {
				t.Errorf("List = %+v, want nil", list)
			}
			var failed ErrListFailed
			if !errors.As(err, &failed) {
				t.Fatalf("error = %v (%T), want ErrListFailed", err, err)
			}
			var missing ErrListMissing
			if !errors.As(err, &missing) {
				t.Errorf("error = %v, want it to wrap ErrListMissing", err)
			}
		})
	}
}

func TestList_CancelledContextEndsTheCall(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	client := newTestClient(t, func(_ http.ResponseWriter, r *http.Request) {
		close(arrived)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	// Runs before the server closes, which waits for the handler.
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	result := make(chan error, 1)
	go func() {
		_, err := client.List(ctx)
		result <- err
	}()

	const limit = 10 * time.Second
	select {
	case <-arrived:
	case <-time.After(limit):
		t.Fatal("the request did not reach the server")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("error = %v, want context.Canceled", err)
		}
	case <-time.After(limit):
		t.Fatal("List did not return after its context was cancelled")
	}
}

// grpcLikeAdapter is a connection without the REST adapter's DoRequest.
type grpcLikeAdapter struct{}

func (grpcLikeAdapter) Connection() grpc.ClientConnInterface { return nil }
func (grpcLikeAdapter) Close() error                         { return nil }
func (grpcLikeAdapter) IsConnected() bool                    { return true }
func (grpcLikeAdapter) Target() string                       { return "platform.example:9443" }

func TestNewClient_RefusesAConnectionThatIsNotREST(t *testing.T) {
	client, err := NewClient(grpcLikeAdapter{})
	if client != nil {
		t.Errorf("client = %+v, want nil", client)
	}
	var required ErrRESTRequired
	if !errors.As(err, &required) {
		t.Fatalf("error = %v (%T), want ErrRESTRequired", err, err)
	}
	if required.Target != "platform.example:9443" || !strings.Contains(err.Error(), "needs a REST connection") {
		t.Errorf("error = %q, want it to name the target and the REST requirement", err)
	}
}

func TestNewClient_RefusesANilConnection(t *testing.T) {
	client, err := NewClient(nil)
	if client != nil {
		t.Errorf("client = %+v, want nil", client)
	}
	if !errors.Is(err, common.ErrNilConnection) {
		t.Errorf("error = %v, want common.ErrNilConnection", err)
	}
}
