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
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant/quota"
)

func TestContainerCreate_QuotaRefusalStatus(t *testing.T) {
	h := NewContainerHandlers(newMockOrchestrator(), nil)
	for want, err := range map[int]error{
		http.StatusTooManyRequests:    quota.ErrQuotaExceeded{Resource: quota.ResourceContainers},
		http.StatusServiceUnavailable: quota.ErrStoreFailed{Operation: "read", Err: errors.New("down")},
	} {
		w := httptest.NewRecorder()
		h.writeContainerError(w, "create", err)
		assert.Equal(t, want, w.Code, "%v", err)
	}
}
