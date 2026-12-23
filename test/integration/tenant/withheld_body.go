// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later

package tenant

import "fmt"

// withheldBody is what a refusal assertion prints for a response: the body
// of a refusal, but never the body of a success, which on a regressed
// authorization check carries a credential (an owner invitation's token).
func withheldBody(status int, body string) string {
	if status >= 200 && status < 300 {
		return fmt.Sprintf("HTTP %d (a success body is withheld: it may carry a token)", status)
	}
	return fmt.Sprintf("HTTP %d %s", status, body)
}
