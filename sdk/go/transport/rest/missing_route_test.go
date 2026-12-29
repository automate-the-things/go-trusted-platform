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
	"net/http"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestMissingRoute_IsNotTheNotFoundOfAService wants a path the server does not
// have to be Unimplemented, as over gRPC, and a service's 404 to stay NotFound.
func TestMissingRoute_IsNotTheNotFoundOfAService(t *testing.T) {
	const path = "/api/v1/idevid/info"
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	otherMethod := http.NewServeMux()
	otherMethod.HandleFunc("POST "+path, answer(http.StatusOK, `{}`))

	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		want    codes.Code
		message string
	}{
		"no route":              {http.NotFound, codes.Unimplemented, "the server has no REST route for this method (HTTP 404)"},
		"route of another verb": {otherMethod.ServeHTTP, codes.Unimplemented, "the server has no REST route for this method (HTTP 405)"},
		"no route in the web service": {
			answer(http.StatusNotFound, `{"error":"not found","path":"`+path+`","message":"the requested API endpoint does not exist"}`),
			codes.Unimplemented, "the server has no REST route for this method (HTTP 404)",
		},
		"the service's answer":      {answer(http.StatusNotFound, `{"error":"IDevID not found"}`), codes.NotFound, "IDevID not found"},
		"a plain answer of a route": {answer(http.StatusNotFound, "no such device"), codes.NotFound, "no such device"},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := adapterAgainst(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path { // Connect asks another route first.
					tc.handler(w, r)
				}
			})
			err := a.Connection().Invoke(context.Background(), platformv1.IDevIDService_GetIDevIDInfo_FullMethodName,
				&platformv1.GetIDevIDInfoRequest{}, &platformv1.GetIDevIDInfoResponse{})
			if st := status.Convert(err); st.Code() != tc.want || st.Message() != tc.message {
				t.Errorf("err = %v, want %s: %s", err, tc.want, tc.message)
			}
		})
	}
}
