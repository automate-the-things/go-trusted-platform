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

package daemon

import (
	"net/http"
	"strings"
)

// certificateKeyMismatchText is the text of the TPM library's refusal of a
// certificate issued for another key than the one the TPM holds. The SDK does
// not export that error, so the text is what identifies it.
const certificateKeyMismatchText = "certificate public key does not match"

// isCertificateKeyMismatch reports whether err refuses a certificate because
// it was issued for another key: the caller sent the wrong certificate, and
// the TPM did not fail.
func isCertificateKeyMismatch(err error) bool {
	return err != nil && strings.Contains(err.Error(), certificateKeyMismatchText)
}

// installCertHTTPStatus returns the HTTP status for a failed IDevID or IAK
// certificate install.
func installCertHTTPStatus(err error) int {
	if isCertificateKeyMismatch(err) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}
