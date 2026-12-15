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

package response

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/internal/keymaterial"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// secretPayload is a response payload that carries key material.
type secretPayload struct {
	Secret []byte `json:"secret" yaml:"secret"`
}

// exportedMarkerPayload declares the old public marker method: it no longer
// opts a payload into redaction, only the package-internal wrapper does.
type exportedMarkerPayload struct {
	Secret []byte `json:"secret"`
}

func (*exportedMarkerPayload) CarriesKeyMaterial() {}

// A payload marked by keymaterial.Wrap is logged redacted, bare or in an envelope.
func TestLoggedBody_KeyMaterialWrapperRedacts(t *testing.T) {
	wrapped := keymaterial.Wrap(&secretPayload{Secret: []byte("s3cret")})
	encoded := []byte(`{"secret":"czNjcmV0"}`)
	if got := loggedBody(wrapped, encoded); got != redactedResponse {
		t.Fatalf("bare wrapped payload logged as %q, want %q", got, redactedResponse)
	}
	if got := loggedBody(&restwire.WebServiceResponse{Payload: wrapped}, encoded); got != redactedResponse {
		t.Fatalf("enveloped wrapped payload logged as %q, want %q", got, redactedResponse)
	}
	if got := loggedBody(struct{ A int }{1}, []byte(`{"A":1}`)); got != `{"A":1}` {
		t.Fatalf("plain payload logged as %q", got)
	}
}

// The redaction marker has no public method hook: an exported
// CarriesKeyMaterial method alone is logged like any other payload.
func TestLoggedBody_ExportedMarkerMethodDoesNotRedact(t *testing.T) {
	encoded := []byte(`{"secret":"czNjcmV0"}`)
	if got := loggedBody(&exportedMarkerPayload{Secret: []byte("s3cret")}, encoded); got != string(encoded) {
		t.Fatalf("payload with the exported method logged as %q, want the body", got)
	}
}

// The wrapper sends the same body as the bare payload, in JSON and YAML, and
// keeps the secret out of the debug log.
func TestSuccess200_KeyMaterialWrapperSendsPayloadLogsRedacted(t *testing.T) {
	payload := &secretPayload{Secret: []byte("s3cret")}
	for _, accept := range []string{"application/json", "application/yaml"} {
		t.Run(accept, func(t *testing.T) {
			serve := func(p interface{}) (string, string) {
				var logged bytes.Buffer
				writer := NewResponseWriter(logging.NewLogger(slog.LevelDebug, &logged), nil)
				req := httptest.NewRequest(http.MethodPost, "/api/v1/kms/random", nil)
				req.Header.Set("accept", accept)
				rec := httptest.NewRecorder()
				writer.Success200(rec, req, p)
				return rec.Body.String(), logged.String()
			}
			plainBody, _ := serve(payload)
			wrappedBody, wrappedLog := serve(keymaterial.Wrap(payload))
			if wrappedBody != plainBody {
				t.Fatalf("wrapped body = %q, want %q", wrappedBody, plainBody)
			}
			if strings.Contains(wrappedLog, "s3cret") || strings.Contains(wrappedLog, "czNjcmV0") {
				t.Fatalf("debug log carries key material: %s", wrappedLog)
			}
			if !strings.Contains(wrappedLog, redactedResponse) {
				t.Fatalf("debug log lacks the redaction marker: %s", wrappedLog)
			}
		})
	}
}
