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

package platform

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// restAdapter is a mockAdapter that carries REST requests: it records the
// request and decodes answer into the result, or returns err.
type restAdapter struct {
	mockAdapter
	answer string
	err    error
	method string
	path   string
	body   interface{}
	calls  int
}

func (a *restAdapter) DoRequest(_ context.Context, method, path string, body, result interface{}) error {
	a.method, a.path, a.body = method, path, body
	a.calls++
	if a.err != nil {
		return a.err
	}
	return json.Unmarshal([]byte(a.answer), result)
}

func TestClientCapabilities_ReturnsEveryEntryWithItsReason(t *testing.T) {
	adapter := &restAdapter{
		mockAdapter: mockAdapter{connected: true},
		answer: `{"capabilities":[
			{"op":"dns","kind":"service","service":"dns","enabled":false,"reason":"not-configured: dns"},
			{"op":"GET /api/v1/eab/credentials","kind":"route","enabled":true}],
			"total":2,"enabled":1}`,
	}
	c := newClientFromAdapter(adapter, ProtocolREST, nil)

	got, err := c.Capabilities(context.Background())
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	want := []Capability{
		{Op: "dns", Kind: CapabilityKindService, Service: "dns", Reason: "not-configured: dns"},
		{Op: "GET /api/v1/eab/credentials", Kind: CapabilityKindRoute, Enabled: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("capabilities = %+v, want %+v", got, want)
	}
	if adapter.method != "GET" || adapter.path != "/api/v1/capabilities" || adapter.body != nil {
		t.Fatalf("request = %s %s body %v, want GET /api/v1/capabilities with no body",
			adapter.method, adapter.path, adapter.body)
	}
}

func TestClientCapabilities_AnEmptyListIsAnAnswer(t *testing.T) {
	c := newClientFromAdapter(&restAdapter{
		mockAdapter: mockAdapter{connected: true},
		answer:      `{"capabilities":[],"total":0,"enabled":0}`,
	}, ProtocolREST, nil)

	got, err := c.Capabilities(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("Capabilities = %v, %v, want an empty list and no error", got, err)
	}
}

func TestClientCapabilities_RefusesAnAnswerWithoutAList(t *testing.T) {
	for _, answer := range []string{`{}`, `{"capabilities":null,"total":3}`} {
		c := newClientFromAdapter(&restAdapter{
			mockAdapter: mockAdapter{connected: true},
			answer:      answer,
		}, ProtocolREST, nil)

		if got, err := c.Capabilities(context.Background()); !errors.Is(err, ErrNoCapabilitiesList) || got != nil {
			t.Fatalf("answer %s: Capabilities = %v, %v, want ErrNoCapabilitiesList", answer, got, err)
		}
	}
}

func TestClientCapabilities_ReturnsTheRequestError(t *testing.T) {
	refused := errors.New("HTTP 401")
	c := newClientFromAdapter(&restAdapter{
		mockAdapter: mockAdapter{connected: true},
		err:         refused,
	}, ProtocolREST, nil)

	if got, err := c.Capabilities(context.Background()); !errors.Is(err, refused) || got != nil {
		t.Fatalf("Capabilities = %v, %v, want the request's error", got, err)
	}
}

func TestClientCapabilities_UnsupportedOffREST(t *testing.T) {
	c := newClientFromAdapter(&mockAdapter{connected: true}, ProtocolGRPC, nil)

	got, err := c.Capabilities(context.Background())
	var unsupported ErrCapabilitiesUnsupported
	if !errors.As(err, &unsupported) || unsupported.Protocol != ProtocolGRPC || got != nil {
		t.Fatalf("Capabilities = %v, %v, want ErrCapabilitiesUnsupported{grpc}", got, err)
	}
	const want = "grpc transport does not carry the capabilities list: the server serves it over REST only"
	if err.Error() != want {
		t.Fatalf("message = %q, want %q", err.Error(), want)
	}
}

func TestClientCapabilities_RefusedWhenNotConnected(t *testing.T) {
	adapter := &restAdapter{answer: `{"capabilities":[]}`}
	c := newClientFromAdapter(adapter, ProtocolREST, nil)

	if _, err := c.Capabilities(context.Background()); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %v, want ErrNotConnected", err)
	}
	if adapter.calls != 0 {
		t.Fatalf("a disconnected client sent %d requests, want none", adapter.calls)
	}
}
