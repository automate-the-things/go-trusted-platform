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

package transport

import "fmt"

// ErrUnknownTransport is returned when no transport is registered by a name.
type ErrUnknownTransport struct {
	Name string
}

func (e ErrUnknownTransport) Error() string {
	return fmt.Sprintf("switch transport: no transport is registered as %q", e.Name)
}

// ErrAlreadyRegistered is returned when a name already has a transport.
type ErrAlreadyRegistered struct {
	Name string
}

func (e ErrAlreadyRegistered) Error() string {
	return fmt.Sprintf("switch transport: %q is already registered", e.Name)
}

// ErrInvalidRegistration is returned for a registration with no name or no
// transport.
type ErrInvalidRegistration struct {
	Name   string
	Reason string
}

func (e ErrInvalidRegistration) Error() string {
	return fmt.Sprintf("switch transport: cannot register %q: %s", e.Name, e.Reason)
}

// ErrInvalidTarget is returned when a target lacks something the transport
// needs. Nothing was read and no connection was made.
type ErrInvalidTarget struct {
	Field  string
	Reason string
}

func (e ErrInvalidTarget) Error() string {
	return fmt.Sprintf("switch transport: invalid target: field %s: %s", e.Field, e.Reason)
}

// ErrKeyLoad is returned when the private key cannot be read or parsed. No
// connection was made.
type ErrKeyLoad struct {
	Path  string
	Cause error
}

func (e ErrKeyLoad) Error() string {
	return fmt.Sprintf("switch transport: load key %s: %v", e.Path, e.Cause)
}

func (e ErrKeyLoad) Unwrap() error {
	return e.Cause
}

// ErrPinStore is returned when the store of pinned host keys cannot be
// opened. No connection was made.
type ErrPinStore struct {
	Path  string
	Cause error
}

func (e ErrPinStore) Error() string {
	return fmt.Sprintf("switch transport: open pinned host keys %s: %v", e.Path, e.Cause)
}

func (e ErrPinStore) Unwrap() error {
	return e.Cause
}

// ErrNoPin is returned when the store holds no readable pin of the switch for
// its owner. No connection was made.
type ErrNoPin struct {
	Host  string
	Owner string
	Cause error
}

func (e ErrNoPin) Error() string {
	return fmt.Sprintf("switch transport: no pinned host key of %s for owner %q: %v", e.Host, e.Owner, e.Cause)
}

func (e ErrNoPin) Unwrap() error {
	return e.Cause
}

// ErrConnectionFailed is returned when the switch cannot be reached, does not
// prove itself, or refuses the credential.
type ErrConnectionFailed struct {
	Host  string
	Cause error
}

func (e ErrConnectionFailed) Error() string {
	return fmt.Sprintf("switch transport: connection failed to %s: %v", e.Host, e.Cause)
}

func (e ErrConnectionFailed) Unwrap() error {
	return e.Cause
}
