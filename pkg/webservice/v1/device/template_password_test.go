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

package device

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// TestTemplateHandler_RepliesLeaveTheConfigPasswordOut seeds a configuration
// with a management password and reads it over every template route. The stored
// record keeps the password, also after the shown configuration is sent back.
func TestTemplateHandler_RepliesLeaveTheConfigPasswordOut(t *testing.T) {
	h, templates, _ := newServiceTemplateHandler(t)
	ctx := context.Background()
	password := base64.StdEncoding.EncodeToString([]byte("bmc of node one"))
	config := []byte("hostname: edge-01\nbmc:\n  address: 192.0.2.10\n  username: admin\n  password: " + password + "\n")
	body := func(config []byte) string {
		raw, err := json.Marshal(map[string]any{"id": 7001, "name": "edge", "role": "edge", "config": config})
		require.NoError(t, err)
		return string(raw)
	}
	storedConfig := func() string {
		stored, err := templates.Get(ctx, 7001)
		require.NoError(t, err)
		return string(stored.Config)
	}

	rec := serveTemplateRoute(h.CreateTemplate, http.MethodPost, "/device/templates", "/device/templates", body(config))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := decodeTemplate(t, rec)
	require.Equal(t, string(config), storedConfig(), "the stored record is the seeded one")

	rec = serveTemplateRoute(h.GetTemplate, http.MethodGet, "/device/templates/{id}", "/device/templates/7001", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got := decodeTemplate(t, rec)

	rec = serveTemplateRoute(h.FindTemplateByName, http.MethodGet, "/device/templates/name/{name}", "/device/templates/name/edge", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	found := decodeTemplate(t, rec)

	rec = serveTemplateRoute(h.ListTemplates, http.MethodGet, "/device/templates", "/device/templates?page=1&page_size=10", "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var list TemplateListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Templates, 1)

	rec = serveTemplateRoute(h.UpdateTemplate, http.MethodPut, "/device/templates/{id}", "/device/templates/7001",
		body(bytes.Replace(got.Config, []byte("edge-01"), []byte("edge-02"), 1)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	updated := decodeTemplate(t, rec)

	for name, shown := range map[string][]byte{
		"create": created.Config, "get": got.Config, "find": found.Config,
		"list": list.Templates[0].Config, "update": updated.Config,
	} {
		assert.Contains(t, string(shown), "address: 192.0.2.10", name)
		assert.NotContains(t, string(shown), password, name)
	}
	assert.Contains(t, storedConfig(), "edge-02")
	assert.Equal(t, string(updated.Config), string(entities.RedactConfigPassword([]byte(storedConfig()))))
	assert.Contains(t, storedConfig(), password, "a template sent back as it was shown keeps its password")
}
