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

package store

// ErrMissingDependency reports a constructor called without a dependency.
type ErrMissingDependency struct {
	Name string
}

// Error implements the error interface.
func (e *ErrMissingDependency) Error() string {
	return "policy store: missing " + e.Name
}

// ErrInvalidModule reports a module Set refuses: its name is not one the OPA
// engine loads, it is empty or too long, or it does not compile with the
// policies the engine holds. Nothing is saved.
type ErrInvalidModule struct {
	Name   string
	Reason string
}

// Error implements the error interface.
func (e *ErrInvalidModule) Error() string {
	return "policy store: module " + e.Name + " refused: " + e.Reason
}

// ErrModuleNotFound reports a name the store holds no module for.
type ErrModuleNotFound struct {
	Name string
}

// Error implements the error interface.
func (e *ErrModuleNotFound) Error() string {
	return "policy store: no module " + e.Name
}

// ErrPolicyEngineUnavailable reports that Set could not compile the module:
// the binary is built without the opa tag, or the engine failed to start.
// Nothing is saved, so no module is held that was never compiled.
type ErrPolicyEngineUnavailable struct {
	Cause error
}

// Error implements the error interface.
func (e *ErrPolicyEngineUnavailable) Error() string {
	return "policy store: policy engine unavailable: " + e.Cause.Error()
}

// Unwrap returns the engine failure.
func (e *ErrPolicyEngineUnavailable) Unwrap() error { return e.Cause }

// ErrStoreUnavailable reports a datastore operation that failed.
type ErrStoreUnavailable struct {
	Op    string
	Cause error
}

// Error implements the error interface.
func (e *ErrStoreUnavailable) Error() string {
	return "policy store: store " + e.Op + " failed: " + e.Cause.Error()
}

// Unwrap returns the store failure.
func (e *ErrStoreUnavailable) Unwrap() error { return e.Cause }

// ErrKeyCollision reports two distinct names that hash to the same record ID.
// The write is refused rather than overwriting the other name's module.
type ErrKeyCollision struct {
	Name   string
	Stored string
}

// Error implements the error interface.
func (e *ErrKeyCollision) Error() string {
	return "policy store: module " + e.Name + " collides with stored module " + e.Stored
}
