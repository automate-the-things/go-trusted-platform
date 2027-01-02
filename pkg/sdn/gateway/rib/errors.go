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
	"time"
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

// ErrFeedBehind ends the feed of a producer that has not read as many changes
// as rib keeps for it. The producer opens a new one.
type ErrFeedBehind struct {
	Producer Producer
	Bound    int
}

func (e *ErrFeedBehind) Error() string {
	return fmt.Sprintf("rib: producer %q has more than %d changes of its feed unread", string(e.Producer), e.Bound)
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

// ErrRetentionRecord: the retention record could not be read or written.
type ErrRetentionRecord struct {
	Path  string
	Op    string
	Cause error
}

func (e *ErrRetentionRecord) Error() string {
	return fmt.Sprintf("rib: retention record: %s %q: %v", e.Op, e.Path, e.Cause)
}

func (e *ErrRetentionRecord) Unwrap() error { return e.Cause }

// ErrDeadlineToCome is returned by Cleanup for a producer that may still come
// back for its routes.
type ErrDeadlineToCome struct {
	Producer Producer
	// Left is the time until the producer's routes may be deleted.
	Left time.Duration
}

func (e *ErrDeadlineToCome) Error() string {
	return fmt.Sprintf("rib: the routes of producer %q stay until their deadline, %s from now", string(e.Producer), e.Left)
}
