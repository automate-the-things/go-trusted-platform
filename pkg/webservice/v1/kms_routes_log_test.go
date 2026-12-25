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
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// TestKMSRoutes_FailClosedLogsTheDiagnostic: when the RBAC guard cannot be
// built, the KMS routes refuse every request and the log carries the
// diagnostic docs/kms/api.md tells an operator to look for. Logger.Error
// drops its trailing arguments, so the message must be part of what is
// logged (#2849 Codex P2).
func TestKMSRoutes_FailClosedLogsTheDiagnostic(t *testing.T) {
	var logged bytes.Buffer
	logger := logging.NewLogger(slog.LevelDebug, &logged)
	respWriter := response.NewResponseWriter(logger, nil)
	v1Router := NewRouter(logger, nil, nil, nil, &testHandlerRegistry{
		tokenHandler:   &sessionAuth{roles: []string{common.ROLE_ADMIN}, tenantID: "system"},
		responseWriter: respWriter,
		tenantID:       "system",
		kmsKeyMgmt:     &stubKMSClient{},
	}, respWriter).(*Router)

	root := mux.NewRouter()
	v1Router.router = root.PathPrefix("/api/v1").Subrouter()
	v1Router.gatedGroups = make(map[string]*mux.Router)
	// NewSessionGuard rejects a nil response writer.
	v1Router.responseWriter = nil

	v1Router.kmsRoutes()

	assert.Equal(t, http.StatusUnauthorized, probe(root, http.MethodGet, "/api/v1/kms/keys"))
	assert.True(t, strings.Contains(logged.String(), "KMS routes refuse every request"),
		"the fail-closed KMS mount logged no diagnostic: %q", logged.String())
}
