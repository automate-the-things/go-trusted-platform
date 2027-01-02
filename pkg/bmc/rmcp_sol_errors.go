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

package bmc

import "fmt"

// ErrSOLActivateFailed indicates the SOL payload activation command failed.
type ErrSOLActivateFailed struct {
	Cause error
}

func (e ErrSOLActivateFailed) Error() string {
	msg := "bmc: SOL activate payload failed"
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrSOLActivateFailed) Unwrap() error {
	return e.Cause
}

// ErrSOLDeactivateFailed indicates the SOL payload deactivation command failed.
type ErrSOLDeactivateFailed struct {
	Cause error
}

func (e ErrSOLDeactivateFailed) Error() string {
	msg := "bmc: SOL deactivate payload failed"
	if e.Cause != nil {
		msg = fmt.Sprintf("%s: %v", msg, e.Cause)
	}
	return msg
}

func (e ErrSOLDeactivateFailed) Unwrap() error {
	return e.Cause
}

// ErrSOLSessionClosed indicates the SOL session has been closed.
type ErrSOLSessionClosed struct{}

func (e ErrSOLSessionClosed) Error() string {
	return "bmc: SOL session is closed"
}

// ErrSOLWriteTooLarge indicates a SOL write carried more character data than
// one SOL packet can hold.
type ErrSOLWriteTooLarge struct {
	Size int
	Max  int
}

func (e ErrSOLWriteTooLarge) Error() string {
	return fmt.Sprintf("bmc: SOL write of %d bytes exceeds the %d-byte packet bound", e.Size, e.Max)
}

// ErrSOLDeliveryFailed indicates that the BMC did not take console input, or a
// serial break, within the bounded retries. Undelivered counts the characters
// of the packet it did not take.
type ErrSOLDeliveryFailed struct {
	Undelivered int
	Attempts    int
	// Cause is ErrSOLTimeout when the BMC did not answer, and ErrSOLRefused
	// when it answered that it took nothing.
	Cause error
}

func (e ErrSOLDeliveryFailed) Error() string {
	return fmt.Sprintf("bmc: SOL input not delivered after %d attempts, %d characters left: %v", e.Attempts, e.Undelivered, e.Cause)
}

func (e ErrSOLDeliveryFailed) Unwrap() error {
	return e.Cause
}

// ErrSOLRefused indicates the BMC answered a SOL packet without taking it.
type ErrSOLRefused struct{}

func (e ErrSOLRefused) Error() string {
	return "bmc: the controller did not accept the SOL packet"
}

// ErrSOLProtectionMismatch indicates a packet on the console's connection
// whose integrity or confidentiality is not what the session negotiated.
type ErrSOLProtectionMismatch struct {
	Authenticated bool
	Encrypted     bool
}

func (e ErrSOLProtectionMismatch) Error() string {
	return fmt.Sprintf("bmc: SOL packet protection is not the negotiated one (authenticated %t, encrypted %t)", e.Authenticated, e.Encrypted)
}

// ErrSOLStalePacket indicates a packet on the console's connection that is not
// newer than one the console already took: a copy the network delivered again,
// or one that arrived after its successor.
type ErrSOLStalePacket struct {
	Sequence uint32
}

func (e ErrSOLStalePacket) Error() string {
	return fmt.Sprintf("bmc: SOL packet %d is not newer than the last one", e.Sequence)
}

// ErrSOLSessionMismatch indicates a packet on the console's connection that
// names another session.
type ErrSOLSessionMismatch struct {
	SessionID uint32
}

func (e ErrSOLSessionMismatch) Error() string {
	return fmt.Sprintf("bmc: SOL packet names session %08x, not the console's", e.SessionID)
}

// ErrSOLTimeout indicates a SOL operation timed out.
type ErrSOLTimeout struct{}

func (e ErrSOLTimeout) Error() string {
	return "bmc: SOL operation timed out"
}
