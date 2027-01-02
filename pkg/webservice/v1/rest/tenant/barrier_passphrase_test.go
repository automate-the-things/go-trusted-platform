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

package tenant_test

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	quicbaasiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	platformtenant "github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/tenant"
)

// secretBarrierClient records the secret of each init and unseal.
type secretBarrierClient struct {
	platformtenant.TenantBarrierClient
	secrets []string
}

func (c *secretBarrierClient) TenantBarrierInit(_ context.Context, req *quicbaassdk.QRDBTenantBarrierInitRequest) error {
	c.secrets = append(c.secrets, string(req.Passphrase))
	return nil
}

func (c *secretBarrierClient) TenantBarrierUnseal(_ context.Context, req *quicbaassdk.QRDBTenantBarrierUnsealRequest) error {
	c.secrets = append(c.secrets, string(req.Key))
	return nil
}

// The operator's passphrase reaches the barrier backend byte for byte, and a
// body that cannot be decoded is refused without repeating any part of it.
func TestTenantRouter_BarrierPassphrase(t *testing.T) {
	const secret = "hunter2 is not base64"
	client := &secretBarrierClient{}
	_, router := mount(t, daemon.NewTenantGRPCServer(
		daemon.WithTenantManager(newManager(t, client, nil)),
		daemon.WithTenantLogger(slog.New(slog.NewTextHandler(io.Discard, nil)))))
	post := func(action, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/tenant-a/barrier/"+action, strings.NewReader(body))
		session := iammw.NewIAMSession(&quicbaasiam.User{ID: "1", TenantID: "tenant-a"})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req.WithContext(iammw.SetSessionInContext(req.Context(), session)))
		return rec
	}

	for action, field := range map[string]string{"init": "passphrase", "unseal": "key"} {
		t.Run(action, func(t *testing.T) {
			client.secrets = nil
			passphrase := "p\x00ss\xffphrase"
			rec := post(action, `{"`+field+`":"`+base64.StdEncoding.EncodeToString([]byte(passphrase))+`"}`)
			require.Equal(t, map[string]int{"init": http.StatusCreated, "unseal": http.StatusOK}[action], rec.Code, rec.Body.String())
			assert.Equal(t, []string{passphrase}, client.secrets)

			for _, body := range []string{`{"` + field + `":"` + secret + `"}`, `{"` + field + `":` + secret + `}`} {
				rec = post(action, body)
				assert.Equal(t, http.StatusBadRequest, rec.Code)
				assert.Contains(t, rec.Body.String(), tenant.ErrBarrierBodyMalformed{}.Error())
				assert.NotContains(t, rec.Body.String(), "hunter2")
			}
			rec = post(action, `{}`)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Len(t, client.secrets, 1, "a refused body never reaches the backend")
		})
	}
}
