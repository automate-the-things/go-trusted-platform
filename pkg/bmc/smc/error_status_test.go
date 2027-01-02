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

package smc

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
)

// Every error a CGI answer causes gives its HTTP status as a value, so a
// caller that chooses another backend on 501 does not read the text.
func TestCGIErrorsCarryTheirHTTPStatus(t *testing.T) {
	const status = http.StatusNotImplemented
	for _, err := range []error{
		ErrLoginFailed{StatusCode: status},
		ErrUploadFailed{StatusCode: status},
		ErrValidateFailed{StatusCode: status},
		ErrResetFailed{StatusCode: status},
		ErrDefaultSSLFailed{StatusCode: status},
	} {
		t.Run(fmt.Sprintf("%T", err), func(t *testing.T) {
			var typed interface{ HTTPStatus() int }
			if !errors.As(fmt.Errorf("replace: %w", err), &typed) {
				t.Fatalf("%T has no HTTPStatus method", err)
			}
			if got := typed.HTTPStatus(); got != status {
				t.Errorf("HTTPStatus = %d, want %d", got, status)
			}
		})
	}
}
