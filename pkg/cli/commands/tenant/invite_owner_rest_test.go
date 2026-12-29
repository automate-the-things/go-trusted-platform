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

package tenant

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// restTenantStandIn serves the tenant routes the way the daemon's REST
// handlers do: the list reads limit and offset from the query only (a GET
// body is never read). byName says whether /by-name/{name} is served.
type restTenantStandIn struct {
	mu      sync.Mutex
	names   []string
	byName  bool
	offsets []int
	// listStatus, when set, is the status every list request answers.
	listStatus int
	invited    []string
}

func (st *restTenantStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	st.mu.Lock()
	defer st.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := r.URL.Path
	switch {
	case path == "/health/live":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/tenants/by-name/"):
		name := strings.TrimPrefix(path, "/api/v1/tenants/by-name/")
		for i, n := range st.names {
			if st.byName && n == name {
				_ = json.NewEncoder(w).Encode(map[string]any{"tenant": map[string]any{"id": tenantIDAt(i), "name": n}})
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "not found"})
	case r.Method == http.MethodGet && path == "/api/v1/tenants":
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 {
			limit = 100
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		st.offsets = append(st.offsets, offset)
		if st.listStatus != 0 {
			w.WriteHeader(st.listStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "store unavailable"})
			return
		}
		page := []map[string]any{}
		for i := offset; i < len(st.names) && i < offset+limit; i++ {
			page = append(page, map[string]any{"id": tenantIDAt(i), "name": st.names[i]})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tenants": page, "total": len(st.names)})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/initial-admin-invitation"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/tenants/"), "/initial-admin-invitation")
		st.invited = append(st.invited, id)
		_ = json.NewEncoder(w).Encode(map[string]any{"invitation": map[string]any{
			"id": 42, "token": "tok-rest", "tenantId": id, "email": "owner@example.com",
			"role": "tenant-owner", "status": "INVITATION_STATUS_PENDING",
		}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func captureInviteOwnerOut(t *testing.T) *bytes.Buffer {
	t.Helper()
	saved := inviteOwnerOut
	t.Cleanup(func() { inviteOwnerOut = saved })
	var buf bytes.Buffer
	inviteOwnerOut = &buf
	return &buf
}

func tenantIDAt(i int) string { return fmt.Sprintf("t-%03d", i) }

func restFlags(t *testing.T, st *restTenantStandIn) *cli.CommonFlags {
	t.Helper()
	srv := httptest.NewTLSServer(st)
	t.Cleanup(srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	return &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{Name: "rest-stand-in", Type: cli.ContextTypeRemote, Protocol: "rest",
				Remote: &cli.RemoteContext{Server: srv.URL, CACert: ca, Token: "test-token"}}, nil
		},
	}
}

// standInWithTargetOnPage2 holds 150 tenants, the target the 131st.
func standInWithTargetOnPage2(byName bool) *restTenantStandIn {
	st := &restTenantStandIn{byName: byName}
	for i := 0; i < 150; i++ {
		st.names = append(st.names, fmt.Sprintf("tenant-%03d", i))
	}
	st.names[130] = "far-tenant"
	return st
}

// TestRunTenantInviteOwner_OverRESTFindsATenantBeyondPageOne drives the
// verb through the SDK's REST transport against a server without the
// by-name route: the list fallback must reach the second page.
func TestRunTenantInviteOwner_OverRESTFindsATenantBeyondPageOne(t *testing.T) {
	st := standInWithTargetOnPage2(false)
	captureInviteOwnerOut(t)

	require.NoError(t, runTenantInviteOwner(restFlags(t, st), &inviteOwnerOptions{Tenant: "far-tenant", Email: "owner@example.com"}))
	assert.Equal(t, []int{0, 100}, st.offsets, "the second list request must carry offset 100 in the query")
	assert.Equal(t, []string{tenantIDAt(130)}, st.invited)
}

// TestRunTenantInviteOwner_OverRESTByName resolves the name on the by-name
// route the SDK and the daemon now share, with no list scan.
func TestRunTenantInviteOwner_OverRESTByName(t *testing.T) {
	st := standInWithTargetOnPage2(true)
	captureInviteOwnerOut(t)

	require.NoError(t, runTenantInviteOwner(restFlags(t, st), &inviteOwnerOptions{Tenant: "far-tenant", Email: "owner@example.com"}))
	assert.Empty(t, st.offsets)
	assert.Equal(t, []string{tenantIDAt(130)}, st.invited)
}

// TestRunTenantInviteOwner_ListFailureAfterByName404IsNotNotFound: a by-name
// 404 followed by a failed list proves nothing about the tenant, so the verb
// fails as an operation carrying the list error, never as an unknown tenant.
func TestRunTenantInviteOwner_ListFailureAfterByName404IsNotNotFound(t *testing.T) {
	st := standInWithTargetOnPage2(false)
	st.listStatus = http.StatusServiceUnavailable
	captureInviteOwnerOut(t)

	err := runTenantInviteOwner(restFlags(t, st), &inviteOwnerOptions{Tenant: "far-tenant", Email: "owner@example.com"})
	require.Error(t, err)
	var nf ErrTenantNotFound
	assert.False(t, errors.As(err, &nf), "a list failure must not read as not found: %v", err)
	var op ErrOperationFailed
	require.True(t, errors.As(err, &op), "got %v", err)
	assert.Error(t, op.Err, "the list error is the cause")
	assert.Empty(t, st.invited)
}
