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

package provider

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidCheck reports a check that a suite cannot run or name.
	ErrInvalidCheck = errors.New("provider: invalid check")

	// ErrUnreachable reports a node that did not answer on a transport.
	ErrUnreachable = errors.New("the node cannot be reached")

	// ErrCheckTimeout reports a check that did not end in its time.
	ErrCheckTimeout = errors.New("the check ran past its time")

	// ErrCheckPanicked reports a check that panicked.
	ErrCheckPanicked = errors.New("the check panicked")

	errNoOpen = errors.New("the target has no Open function")
	errNoNode = errors.New("the target opened no node")
)

// skipError is the reason a check does not apply to a node.
type skipError struct{ reason string }

func (e *skipError) Error() string { return e.reason }

// Skip returns the error with which a check says that it does not apply to
// this node, and why. A skipped check is not a pass. A node that cannot be
// reached is a failure and must not be skipped.
func Skip(reason string) error {
	return &skipError{reason: reason}
}

// ContractNumberError reports a node whose contract number is not the suite's.
type ContractNumberError struct {
	Got  uint32
	Want uint32
}

// Error implements the error interface.
func (e *ContractNumberError) Error() string {
	if e.Got == 0 {
		return fmt.Sprintf("the node sends no contract number, want %d", e.Want)
	}
	return fmt.Sprintf("the node's contract number is %d, want %d", e.Got, e.Want)
}

// UnhealthyError reports a node, or components of it, that are not healthy.
type UnhealthyError struct {
	Status     string
	Components []string
}

// Error implements the error interface.
func (e *UnhealthyError) Error() string {
	message := "the node is " + e.Status
	if len(e.Components) > 0 {
		message += ": " + strings.Join(e.Components, "; ")
	}
	return message
}

// ServiceMissingError reports a service that the node must have and does not.
type ServiceMissingError struct {
	Service string
	Err     error
}

// Error implements the error interface.
func (e *ServiceMissingError) Error() string {
	return fmt.Sprintf("the node does not have %s: %v", e.Service, e.Err)
}

// Unwrap returns the node's answer.
func (e *ServiceMissingError) Unwrap() error { return e.Err }

// NoQuestionError reports a service of the contract that the suite does not
// know how to ask.
type NoQuestionError struct{ Service string }

// Error implements the error interface.
func (e *NoQuestionError) Error() string {
	return "the suite has no question for " + e.Service
}
