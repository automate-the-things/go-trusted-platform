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

package platform

import "fmt"

// ErrServiceNotFound is returned when a requested service does not exist
type ErrServiceNotFound struct {
	ServiceName string
}

func (e ErrServiceNotFound) Error() string {
	return fmt.Sprintf("service not found: %s", e.ServiceName)
}

// ErrHealthRegistryNotConfigured is returned when health check operations
// are attempted but the health registry is not configured
type ErrHealthRegistryNotConfigured struct{}

func (e ErrHealthRegistryNotConfigured) Error() string {
	return "health registry not configured"
}

// ErrServiceRegistryNotConfigured is returned when service operations
// are attempted but the service registry is not configured
type ErrServiceRegistryNotConfigured struct{}

func (e ErrServiceRegistryNotConfigured) Error() string {
	return "service registry not configured"
}

// ErrDaemonConfigNotConfigured is returned when protocol status is requested
// but the daemon config is not configured
type ErrDaemonConfigNotConfigured struct{}

func (e ErrDaemonConfigNotConfigured) Error() string {
	return "daemon config not configured"
}

// WrappedError wraps an underlying cause with a contextual message while
// preserving errors.Is / errors.As matching through Unwrap. It replaces
// inline formatted-error constructions that wrap another error.
type WrappedError struct {
	Msg string
	Err error
}

// Error implements the error interface.
func (e *WrappedError) Error() string {
	return e.Msg + ": " + e.Err.Error()
}

// Unwrap returns the wrapped cause.
func (e *WrappedError) Unwrap() error {
	return e.Err
}
