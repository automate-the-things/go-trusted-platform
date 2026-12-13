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

package v1

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
)

type backendGate struct {
	http.Handler
	unimplemented bool
}

func (g backendGate) CapabilityUnimplemented(context.Context) bool { return g.unimplemented }

// slowGate answers only when the request's context ends (or after a
// second): a backend check that does not answer.
type slowGate struct{ http.Handler }

func (slowGate) CapabilityUnimplemented(ctx context.Context) bool {
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
	}
	return true
}

// One deadline covers a whole capabilities request: ten gated routes whose
// checks do not answer hold the listing for one deadline, not ten.
func TestBuildCapabilities_OneRequestWideDeadline(t *testing.T) {
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	router := mux.NewRouter()
	for i := 0; i < 10; i++ {
		router.Handle(fmt.Sprintf("/iam/op%d", i), slowGate{Handler: noop}).Methods(http.MethodPost)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	caps := buildCapabilities(ctx, router, "", nil, nil, nil, nil)
	assert.Less(t, time.Since(start), 500*time.Millisecond, "the checks share the request's deadline")
	assert.Equal(t, 0, caps.Enabled)
}

// A route whose handler says its backend does not serve the operation is
// advertised as disabled ("unimplemented"); a served one stays enabled.
func TestBuildCapabilities_BackendUnimplementedRouteIsDisabled(t *testing.T) {
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	router := mux.NewRouter()
	router.Handle("/iam/apps/{id}", backendGate{Handler: noop, unimplemented: true}).Methods(http.MethodPut)
	router.Handle("/iam/apps/{id}", backendGate{Handler: noop}).Methods(http.MethodGet)

	caps := buildCapabilities(context.Background(), router, "", nil, nil, nil, nil)
	byOp := map[string]Capability{}
	for _, c := range caps.Capabilities {
		byOp[c.Op] = c
	}
	assert.False(t, byOp["PUT /iam/apps/{id}"].Enabled)
	assert.Equal(t, CapabilityReasonUnimplemented, byOp["PUT /iam/apps/{id}"].Reason)
	assert.True(t, byOp["GET /iam/apps/{id}"].Enabled)
	assert.Equal(t, 1, caps.Enabled)
}
