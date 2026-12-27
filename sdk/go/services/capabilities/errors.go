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

package capabilities

import "fmt"

// ErrRESTRequired is returned by NewClient for a connection that is not REST.
type ErrRESTRequired struct {
	// Target is the target of the refused connection.
	Target string
}

func (e ErrRESTRequired) Error() string {
	return fmt.Sprintf("capabilities: the capability list needs a REST connection, and the connection to %q is not one", e.Target)
}

// ErrListFailed is returned when the capability list cannot be read.
type ErrListFailed struct {
	Cause error
}

func (e ErrListFailed) Error() string {
	return fmt.Sprintf("capabilities: failed to list capabilities: %v", e.Cause)
}

// Unwrap returns the underlying error.
func (e ErrListFailed) Unwrap() error {
	return e.Cause
}

// ErrListMissing is the cause of an ErrListFailed when the server's reply
// carries no capability list. It is not the same as an empty list.
type ErrListMissing struct{}

func (e ErrListMissing) Error() string {
	return "the reply carries no capability list"
}
