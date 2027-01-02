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

package registry

import (
	"errors"
	"strings"
	"testing"
)

func TestErrorMessages964(t *testing.T) {
	cause := errors.New("boom")
	tests := []struct {
		err  error
		want []string
	}{
		{ErrImageAlreadyExists{Reference: "apps/web:v1"}, []string{"already exists", "apps/web:v1"}},
		{ErrManifestSigningFailed{KeyID: "k1", Err: cause}, []string{"k1", "boom"}},
		{ErrSigningClientRequired{}, []string{"KMS and crypto clients"}},
		{ErrInvalidSigningRequest{Reason: "empty key ID"}, []string{"invalid signing request", "empty key ID"}},
		{ErrSigningKeyUnavailable{KeyID: "k2"}, []string{"k2", "not found"}},
		{ErrSigningKeyUnavailable{KeyID: "k3", Err: cause}, []string{"k3", "not available", "boom"}},
		{ErrSigningKeyUnsupported{KeyID: "k4", Reason: "RSA"}, []string{"k4", "RSA"}},
		{ErrKeyNotFoundLocal{KeyID: "k5"}, []string{"k5", "not found"}},
	}
	for _, tt := range tests {
		msg := tt.err.Error()
		for _, part := range tt.want {
			if !strings.Contains(msg, part) {
				t.Errorf("%T message %q does not contain %q", tt.err, msg, part)
			}
		}
	}
	if !errors.Is(ErrManifestSigningFailed{KeyID: "k1", Err: cause}, cause) {
		t.Error("ErrManifestSigningFailed does not unwrap to its cause")
	}
	if !errors.Is(ErrSigningKeyUnavailable{KeyID: "k3", Err: cause}, cause) {
		t.Error("ErrSigningKeyUnavailable does not unwrap to its cause")
	}
}
