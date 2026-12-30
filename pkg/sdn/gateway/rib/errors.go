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

package rib

import (
	"errors"
	"fmt"
)

// ErrNotStarted is returned for a call before Start has adopted the kernel's
// routes: a write then could not tell a producer's own route from another's.
var ErrNotStarted = errors.New("rib: not started")

// ErrForeignRoute is why a route is not installed when the kernel already
// holds one of another protocol number for its table, prefix and metric.
var ErrForeignRoute = errors.New("rib: a route of another protocol holds this table, prefix and metric")

// ErrUnknownProducer is returned for a producer that is not configured.
type ErrUnknownProducer struct {
	Producer Producer
}

func (e *ErrUnknownProducer) Error() string {
	return fmt.Sprintf("rib: %q is not a configured route producer", string(e.Producer))
}

// ErrNotRegistered is returned for a change by a producer that has not
// registered.
type ErrNotRegistered struct {
	Producer Producer
}

func (e *ErrNotRegistered) Error() string {
	return fmt.Sprintf("rib: producer %q has not registered", string(e.Producer))
}

// ErrInvalidRoute is returned for a malformed route or rule; the request
// that carries it is refused whole.
type ErrInvalidRoute struct {
	Subject string
	Reason  string
}

func (e *ErrInvalidRoute) Error() string {
	return fmt.Sprintf("rib: invalid %s: %s", e.Subject, e.Reason)
}

// ErrKernel is a failed read or write of the kernel's routing state.
type ErrKernel struct {
	Operation string
	Subject   string
	Cause     error
}

func (e *ErrKernel) Error() string {
	return fmt.Sprintf("rib: %s %s: %v", e.Operation, e.Subject, e.Cause)
}

func (e *ErrKernel) Unwrap() error { return e.Cause }

// ErrRibRunning: a deadline was enforced from outside while a rib runs.
type ErrRibRunning struct{}

func (e *ErrRibRunning) Error() string {
	return "rib: retention record: rib is running and enforces the deadlines"
}

// ErrRetentionRecord: the retention record could not be read or written.
type ErrRetentionRecord struct {
	Path  string
	Op    string
	Cause error
}

func (e *ErrRetentionRecord) Error() string {
	return fmt.Sprintf("rib: retention record %s %q: %v", e.Op, e.Path, e.Cause)
}

func (e *ErrRetentionRecord) Unwrap() error { return e.Cause }

// ErrRetentionDelete: deleting a producer's routes or rules by protocol at
// its deadline failed.
type ErrRetentionDelete struct {
	Producer string
	Cause    error
}

func (e *ErrRetentionDelete) Error() string {
	return fmt.Sprintf("rib: delete routes of producer %q at its deadline: %v", e.Producer, e.Cause)
}

func (e *ErrRetentionDelete) Unwrap() error { return e.Cause }
