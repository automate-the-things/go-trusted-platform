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

import "testing"

// secretPayload is a response payload from another package that opts into
// redaction through the exported marker method alone.
type secretPayload struct {
	Secret []byte `json:"secret"`
}

func (*secretPayload) CarriesKeyMaterial() {}

// The redaction marker is package-internal: payloads opt in by the exported
// CarriesKeyMaterial method, matched structurally, with no public interface.
func TestLoggedBody_KeyMaterialMarkerIsInternal(t *testing.T) {
	var _ keyMaterial = (*secretPayload)(nil)

	payload := &secretPayload{Secret: []byte("s3cret")}
	if got := loggedBody(payload, []byte(`{"secret":"czNjcmV0"}`)); got != redactedResponse {
		t.Fatalf("bare payload logged as %q, want %q", got, redactedResponse)
	}
	if got := loggedBody(struct{ A int }{1}, []byte(`{"A":1}`)); got != `{"A":1}` {
		t.Fatalf("plain payload logged as %q", got)
	}
}
