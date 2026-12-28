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

package webservice

import "fmt"

// WrappedError wraps an underlying cause with a contextual message while
// preserving errors.Is / errors.As matching through Unwrap. It replaces
// inline formatted-error constructions that wrap another error.
type WrappedError struct {
	Msg string
	Err error
}

// ErrVirtualHostHome is returned for a virtual host that serves files and
// names no directory of its own below the home of its listener. Such a host
// would serve the listener's home, its documentation, or a directory outside
// both.
type ErrVirtualHostHome struct {
	// Listener is the name of the webservices entry.
	Listener string
	// Host is the first host name of the virtual host.
	Host string
	// Home is the home the virtual host is configured with.
	Home string
}

// Error implements the error interface.
func (e *ErrVirtualHostHome) Error() string {
	return fmt.Sprintf("webservice %q: virtual host %q: home %q is refused; "+
		"name a directory of its own below the listener's home, outside %s/",
		e.Listener, e.Host, e.Home, documentationDir)
}

// Error implements the error interface.
func (e *WrappedError) Error() string {
	return e.Msg + ": " + e.Err.Error()
}

// Unwrap returns the wrapped cause.
func (e *WrappedError) Unwrap() error {
	return e.Err
}
