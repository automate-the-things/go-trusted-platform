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

package compute

import (
	"errors"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
)

var (
	// ErrSharedFolderRefused is returned for anything that would show a guest
	// a folder of its host, such as a directory given as a disk
	ErrSharedFolderRefused = qemu.ErrSharedFolderRefused

	// ErrInstanceNotFound is returned when an instance cannot be found
	ErrInstanceNotFound = errors.New("instance not found")

	// ErrInstanceAlreadyExists is returned when creating an instance that already exists
	ErrInstanceAlreadyExists = errors.New("instance already exists")

	// ErrInstanceNotRunning is returned when attempting an operation on a stopped instance
	ErrInstanceNotRunning = errors.New("instance is not running")

	// ErrInstanceAlreadyRunning is returned when attempting to start an already running instance
	ErrInstanceAlreadyRunning = errors.New("instance is already running")

	// ErrInstanceNotSuspended is returned when resuming an instance that is
	// not suspended
	ErrInstanceNotSuspended = errors.New("instance is not suspended")

	// ErrVMExitedDuringStart is returned when QEMU exits before its QMP
	// monitor accepts a connection; the cause carries QEMU's reason
	ErrVMExitedDuringStart = errors.New("QEMU exited during start")

	// ErrMonitorNotReady is returned when QEMU keeps running but its QMP
	// monitor does not accept a connection within the start deadline
	ErrMonitorNotReady = errors.New("QMP monitor not ready")

	// ErrInvalidConfiguration is returned when the configuration is invalid
	ErrInvalidConfiguration = errors.New("invalid configuration")

	// ErrUnsupportedHostArch is returned when the local QEMU defaults are
	// derived from a host architecture with no compute VM guest mapping
	ErrUnsupportedHostArch = errors.New("unsupported host architecture for compute VMs")

	// ErrInvalidInstanceID is returned when an instance ID is invalid
	ErrInvalidInstanceID = errors.New("invalid instance ID")

	// ErrInvalidProfile is returned when a device profile is invalid
	ErrInvalidProfile = errors.New("invalid device profile")

	// ErrNetworkAttachmentFailed is returned when network attachment fails
	ErrNetworkAttachmentFailed = errors.New("network attachment failed")

	// ErrNetworkDetachmentFailed is returned when network detachment fails
	ErrNetworkDetachmentFailed = errors.New("network detachment failed")

	// ErrInvalidInterface is returned when a network interface has a value
	// the machine cannot take
	ErrInvalidInterface = errors.New("invalid network interface")

	// ErrInterfaceNotFound is returned when a machine has no network
	// interface with the given id
	ErrInterfaceNotFound = errors.New("network interface not found")

	// ErrManagementInterface is returned when the management interface would
	// be detached
	ErrManagementInterface = errors.New("the management interface cannot be detached")

	// ErrInterfaceHeldByGuest is returned when the guest has not given up an
	// interface that is being detached. Its port is closed; the detach can be
	// repeated
	ErrInterfaceHeldByGuest = qemu.ErrInterfaceHeldByGuest

	// ErrOrchestratorNotInitialized is returned when orchestrator is not properly initialized
	ErrOrchestratorNotInitialized = errors.New("orchestrator not initialized")

	// ErrUnsupportedOperation is returned when an operation is not supported
	ErrUnsupportedOperation = errors.New("unsupported operation")

	// ErrInvalidState is returned when an instance is in an invalid state for the requested operation
	ErrInvalidState = errors.New("invalid instance state")

	// ErrTimeout is returned when an operation times out
	ErrTimeout = errors.New("operation timeout")

	// ErrResourceExhausted is returned when system resources are exhausted
	ErrResourceExhausted = errors.New("resource exhausted")

	// ErrUnsupportedDiskFormat is returned when an internal snapshot is
	// requested for an instance whose disk image is not qcow2
	ErrUnsupportedDiskFormat = errors.New("unsupported disk format: internal snapshots require qcow2")

	// ErrInvalidSnapshotName is returned when a snapshot name fails validation
	ErrInvalidSnapshotName = errors.New("invalid snapshot name")

	// ErrSnapshotNotFound is returned when a snapshot does not exist
	ErrSnapshotNotFound = errors.New("snapshot not found")

	// ErrVTPMNotAvailable is returned when an instance has no vTPM to attest
	ErrVTPMNotAvailable = errors.New("vTPM not available for instance")

	// ErrVTPMBundleUnreadable is returned when the vTPM bundle of a machine is
	// there and cannot be read, so nobody knows whether it is still the one the
	// machine was created with
	ErrVTPMBundleUnreadable = errors.New("the vTPM bundle of the instance cannot be read")

	// ErrVTPMBundleChanged is returned when a machine is started and the vTPM
	// bundle it was created with is gone, or a later bundle has its ID
	ErrVTPMBundleChanged = errors.New("the vTPM bundle of the instance is not the one it was created with")

	// ErrInvalidAttestationEvidence is returned when attestation evidence
	// submitted for verification is missing required fields
	ErrInvalidAttestationEvidence = errors.New("invalid attestation evidence")

	// ErrVTPMIdentityRequired is returned when a VM asks for a TPM but no vTPM
	// generator is wired into the orchestrator, so no profile-bound vTPM bundle
	// can be provisioned. The VM is not created: an anonymous swtpm would carry
	// no identity to attest. The operator must wire the vTPM subsystem or create
	// the VM without a TPM.
	ErrVTPMIdentityRequired = errors.New("a VM with a vTPM requires a vTPM generator, but none is configured")

	// ErrInvalidLogRequest is returned when a page of a log is asked for with
	// a line count out of bounds or a cursor that is not at the start of a line
	ErrInvalidLogRequest = errors.New("invalid log request")

	// ErrLogPositionGone is returned when a cursor belongs to an earlier run
	// or to a part of the log that is gone; LogPositionGoneError carries it
	ErrLogPositionGone = errors.New("log position is gone")
)

// InterfaceModeError is returned when an interface is attached to a machine
// whose network mode gives it no management interface. The first interface of
// the list is always the management interface.
type InterfaceModeError struct {
	// Mode is the network mode of the machine.
	Mode string
}

// Error implements the error interface.
func (e *InterfaceModeError) Error() string {
	return `a machine with network mode "` + e.Mode + `" takes no network interface`
}

// Unwrap returns ErrInvalidState.
func (e *InterfaceModeError) Unwrap() error {
	return ErrInvalidState
}

// LogPositionGoneError is ErrLogPositionGone with the oldest position left.
type LogPositionGoneError struct {
	// Oldest is the cursor of the first line the log still holds.
	Oldest string
}

// Error implements the error interface.
func (e *LogPositionGoneError) Error() string {
	return ErrLogPositionGone.Error() + ": the oldest position left is " + e.Oldest
}

// Unwrap returns ErrLogPositionGone.
func (e *LogPositionGoneError) Unwrap() error {
	return ErrLogPositionGone
}

// MessageError is a typed error carrying a fully formatted message with no
// underlying cause. It replaces inline formatted-error constructions that do not wrap
// another error.
type MessageError struct {
	Msg string
}

// Error implements the error interface.
func (e *MessageError) Error() string {
	return e.Msg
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

// SentinelCauseError attaches an underlying cause to a package sentinel
// error so errors.Is matches both the sentinel and the cause.
type SentinelCauseError struct {
	Sentinel error
	Cause    error
}

// Error implements the error interface.
func (e *SentinelCauseError) Error() string {
	return e.Sentinel.Error() + ": " + e.Cause.Error()
}

// Unwrap returns the sentinel and the cause for errors.Is / errors.As.
func (e *SentinelCauseError) Unwrap() []error {
	return []error{e.Sentinel, e.Cause}
}
