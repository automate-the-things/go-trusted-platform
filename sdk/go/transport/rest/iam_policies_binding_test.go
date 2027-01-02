// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// boundCallServer counts the connections opened to it and the API requests
// it is sent.
type boundCallServer struct {
	connections atomic.Int64
	apiRequests atomic.Int64
}

// boundCallAdapter connects an adapter to a server that answers every
// request with reply and counts what reaches it.
func boundCallAdapter(t *testing.T, reply string) (*Adapter, *boundCallServer) {
	t.Helper()
	seen := &boundCallServer{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health/live" {
			seen.apiRequests.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			seen.connections.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	a, err := Connect(context.Background(), platform.NewOptions(platform.WithRESTAddr(server.URL), trustServer(server)))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a.(*Adapter), seen
}

// iamPolicyNamedRequests is Create and the methods that carry the name in
// their path, each naming policy.
func iamPolicyNamedRequests(policy string) []iamPolicyRouteCase {
	return append(iamPolicyNameRequests(policy), iamPolicyCreateRequest(policy))
}

// TestIAMPolicyName_RefusedBeforeTheChannelIsBound: a call with a channel
// binding dials a connection of its own and runs the binding callback on it.
// A policy name that cannot be sent is refused before both, so the caller
// reads InvalidArgument and not the error of a dial or of the callback.
func TestIAMPolicyName_RefusedBeforeTheChannelIsBound(t *testing.T) {
	for _, policy := range []string{"", "..", "a//b", "caf\xe9"} {
		for _, tc := range iamPolicyNamedRequests(policy) {
			t.Run(tc.name+" "+strconv.Quote(policy), func(t *testing.T) {
				a, seen := boundCallAdapter(t, tc.reply)
				before := seen.connections.Load()
				called := false
				bind := transport.WithChannelBinding(func(context.Context, []byte) error {
					called = true
					return nil
				})

				err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp, bind)

				if status.Code(err) != codes.InvalidArgument {
					t.Errorf("err = %v, want InvalidArgument", err)
				}
				if called {
					t.Error("the binding callback ran")
				}
				if n := seen.connections.Load() - before; n != 0 {
					t.Errorf("the call opened %d connections, want 0", n)
				}
				if n := seen.apiRequests.Load(); n != 0 {
					t.Errorf("server saw %d API requests, want 0", n)
				}
			})
		}
	}
}

// TestIAMPolicyName_CheckedAgainAfterTheBindingCallback: the callback can
// change the request, so the name it leaves is checked before it is sent.
func TestIAMPolicyName_CheckedAgainAfterTheBindingCallback(t *testing.T) {
	const bad = "caf\xe9"
	for _, tc := range iamPolicyNamedRequests("p1") {
		for _, rename := range []bool{false, true} {
			t.Run(tc.name+" renamed "+strconv.FormatBool(rename), func(t *testing.T) {
				a, seen := boundCallAdapter(t, tc.reply)
				called := false
				bind := transport.WithChannelBinding(func(context.Context, []byte) error {
					called = true
					if !rename {
						return nil
					}
					switch req := tc.req.(type) {
					case *platformv1.CreateIAMPolicyRequest:
						req.Name = bad
					case *platformv1.GetIAMPolicyRequest:
						req.PolicyName = bad
					case *platformv1.UpdateIAMPolicyRequest:
						req.PolicyName = bad
					case *platformv1.DeleteIAMPolicyRequest:
						req.PolicyName = bad
					default:
						t.Errorf("unexpected request type %T", req)
					}
					return nil
				})

				err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp, bind)

				if !called {
					t.Error("the binding callback did not run")
				}
				if !rename {
					if err != nil {
						t.Errorf("Invoke: %v", err)
					}
					if n := seen.apiRequests.Load(); n != 1 {
						t.Errorf("server saw %d API requests, want 1", n)
					}
					return
				}
				if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), "is not valid UTF-8") {
					t.Errorf("err = %v, want InvalidArgument for the name", err)
				}
				if n := seen.apiRequests.Load(); n != 0 {
					t.Errorf("server saw %d API requests, want 0", n)
				}
			})
		}
	}
}
